import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';

const PORT = 3000;
const PYTHON_TIMEOUT_MS = 15_000;
const MAX_CONCURRENT_BRIDGE_CALLS = 6;
const MAX_BRIDGE_STDOUT_BYTES = 10 * 1024 * 1024; // 10 MiB
const MAX_BRIDGE_STDERR_BYTES = 64 * 1024; // 64 KiB
const ALLOWED_SCAN_STATUS_FILTERS = new Set([
  'all',
  'clean',
  'changes_detected',
  'completed_with_warnings',
]);

interface BridgeResponse {
  ok: boolean;
  code?: string;
  error?: string;
  data?: unknown;
}

class BridgeBusyError extends Error {
  constructor() {
    super('FileGuard engine is temporarily busy. Please retry in a moment.');
  }
}

let activeBridgeCalls = 0;

function resolvePythonExecutable(): string {
  const configured = process.env.FILEGUARD_PYTHON?.trim();
  if (configured) {
    return configured;
  }

  const candidates = [
    path.resolve(process.cwd(), '.venv', 'Scripts', 'python.exe'),
    path.resolve(process.cwd(), '.venv', 'bin', 'python'),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }

  return process.platform === 'win32' ? 'python' : 'python3';
}

function terminateChild(child: ReturnType<typeof spawn>): void {
  if (!child.killed) {
    child.kill('SIGTERM');
    const killTimer = setTimeout(() => {
      if (!child.killed) {
        child.kill('SIGKILL');
      }
    }, 1500);
    killTimer.unref();
  }
}

function callFileGuardBridge(payload: Record<string, unknown>): Promise<BridgeResponse> {
  if (activeBridgeCalls >= MAX_CONCURRENT_BRIDGE_CALLS) {
    return Promise.reject(new BridgeBusyError());
  }

  activeBridgeCalls += 1;

  return new Promise((resolve, reject) => {
    const pythonBin = resolvePythonExecutable();
    const child = spawn(pythonBin, ['-m', 'fileguard.bridge'], {
      cwd: process.cwd(),
      stdio: ['pipe', 'pipe', 'pipe'],
      shell: false,
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let settled = false;

    const finish = (cb: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      activeBridgeCalls = Math.max(0, activeBridgeCalls - 1);
      cb();
    };

    const timer = setTimeout(() => {
      terminateChild(child);
      finish(() => reject(new Error('FileGuard engine request timed out.')));
    }, PYTHON_TIMEOUT_MS);

    child.stdout.on('data', (chunk: Buffer) => {
      stdoutBytes += chunk.length;
      if (stdoutBytes > MAX_BRIDGE_STDOUT_BYTES) {
        terminateChild(child);
        finish(() => reject(new Error('FileGuard engine response exceeded size limit.')));
        return;
      }
      stdoutChunks.push(chunk);
    });

    child.stderr.on('data', (chunk: Buffer) => {
      if (stderrBytes < MAX_BRIDGE_STDERR_BYTES) {
        const remaining = MAX_BRIDGE_STDERR_BYTES - stderrBytes;
        stderrChunks.push(chunk.subarray(0, remaining));
        stderrBytes += Math.min(chunk.length, remaining);
      }
    });

    child.on('error', (err) => {
      finish(() => reject(err));
    });

    child.on('close', (code) => {
      const stdout = Buffer.concat(stdoutChunks).toString('utf8');
      const stderr = Buffer.concat(stderrChunks).toString('utf8');

      if (code !== 0 && !stdout.trim()) {
        if (stderr.trim()) {
          console.error('[FileGuard bridge stderr]', stderr.trim());
        }
        finish(() => reject(new Error('FileGuard engine failed to process the request.')));
        return;
      }

      try {
        const parsed = JSON.parse(stdout) as BridgeResponse;
        finish(() => resolve(parsed));
      } catch {
        console.error('[FileGuard bridge parse error]', stderr.trim());
        finish(() => reject(new Error('Invalid response received from FileGuard engine.')));
      }
    });

    child.stdin.write(JSON.stringify(payload));
    child.stdin.end();
  });
}

function statusFromBridgeCode(code?: string): number {
  switch (code) {
    case 'BASELINE_EXISTS':
      return 409;
    case 'NOT_FOUND':
      return 404;
    case 'VALIDATION_ERROR':
    case 'INVALID_BASELINE':
      return 400;
    default:
      return 500;
  }
}

function handleRouteError(res: Response, err: unknown, fallbackMessage: string): void {
  if (err instanceof BridgeBusyError) {
    res.status(429).json({ ok: false, error: err.message });
    return;
  }
  console.error('[FileGuard API error]', err);
  res.status(500).json({ ok: false, error: fallbackMessage });
}

function securityHeadersMiddleware(req: Request, res: Response, next: NextFunction): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');

  if (req.path.startsWith('/api/')) {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  }
  next();
}

function sameOriginMutationGuard(req: Request, res: Response, next: NextFunction): void {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    next();
    return;
  }

  const fetchSite = req.get('sec-fetch-site');
  if (fetchSite && fetchSite.toLowerCase() === 'cross-site') {
    res.status(403).json({ ok: false, error: 'Cross-site state-changing requests are blocked.' });
    return;
  }

  const originHeader = req.get('origin');
  if (originHeader) {
    const rawHost = req.get('x-forwarded-host') || req.get('host') || '';
    const expectedHost = rawHost.split(',')[0]?.trim().toLowerCase() ?? '';
    try {
      const originHost = new URL(originHeader).host.toLowerCase();
      if (!expectedHost || originHost !== expectedHost) {
        res.status(403).json({ ok: false, error: 'Request origin does not match server host.' });
        return;
      }
    } catch {
      res.status(403).json({ ok: false, error: 'Invalid request origin header.' });
      return;
    }
  }

  if (method === 'POST' && !req.is('application/json')) {
    res.status(415).json({ ok: false, error: 'Content-Type must be application/json.' });
    return;
  }

  next();
}

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  app.use(securityHeadersMiddleware);
  app.use('/api', sameOriginMutationGuard);
  app.use(express.json({ limit: '3mb' }));

  app.get('/api/workspace', async (_req, res) => {
    try {
      const result = await callFileGuardBridge({ action: 'workspace_info' });
      if (!result.ok) {
        res.status(statusFromBridgeCode(result.code)).json(result);
        return;
      }
      res.json(result.data);
    } catch (err) {
      handleRouteError(res, err, 'Unable to load FileGuard workspace.');
    }
  });

  app.post('/api/baselines/create', async (req, res) => {
    try {
      const { directory, baselineName, overwrite, followSymlinks } = req.body ?? {};
      if (typeof directory !== 'string' || !directory.trim() || directory.length > 4096) {
        res.status(400).json({ ok: false, error: 'A valid target directory path is required.' });
        return;
      }
      if (typeof baselineName !== 'string' || !baselineName.trim() || baselineName.length > 128) {
        res.status(400).json({ ok: false, error: 'A valid baseline name is required.' });
        return;
      }

      const result = await callFileGuardBridge({
        action: 'create_baseline',
        directory,
        baseline_name: baselineName,
        overwrite: Boolean(overwrite),
        follow_symlinks: Boolean(followSymlinks),
      });
      if (!result.ok) {
        res.status(statusFromBridgeCode(result.code)).json(result);
        return;
      }
      res.status(201).json(result.data);
    } catch (err) {
      handleRouteError(res, err, 'Failed to create baseline.');
    }
  });

  app.get('/api/baselines/:name', async (req, res) => {
    try {
      const result = await callFileGuardBridge({
        action: 'load_baseline',
        name: req.params.name,
      });
      if (!result.ok) {
        res.status(statusFromBridgeCode(result.code)).json(result);
        return;
      }
      res.json(result.data);
    } catch (err) {
      handleRouteError(res, err, 'Failed to load baseline.');
    }
  });

  app.post('/api/baselines/validate', async (req, res) => {
    try {
      const { rawJson } = req.body ?? {};
      if (typeof rawJson !== 'string' || !rawJson.trim()) {
        res.status(400).json({ ok: false, error: 'Paste a JSON baseline manifest to validate.' });
        return;
      }
      const result = await callFileGuardBridge({
        action: 'validate_manifest',
        raw_json: rawJson,
      });
      if (!result.ok) {
        res.status(statusFromBridgeCode(result.code)).json(result);
        return;
      }
      res.json(result.data);
    } catch (err) {
      handleRouteError(res, err, 'Failed to validate manifest.');
    }
  });

  app.post('/api/hash', async (req, res) => {
    try {
      const { rootDirectory, relativePath, followSymlinks } = req.body ?? {};
      if (typeof rootDirectory !== 'string' || !rootDirectory.trim() || rootDirectory.length > 4096) {
        res.status(400).json({ ok: false, error: 'A valid root directory is required.' });
        return;
      }
      if (typeof relativePath !== 'string' || !relativePath.trim() || relativePath.length > 4096) {
        res.status(400).json({ ok: false, error: 'A valid relative file path is required.' });
        return;
      }
      const result = await callFileGuardBridge({
        action: 'hash_file',
        root_directory: rootDirectory,
        relative_path: relativePath,
        follow_symlinks: Boolean(followSymlinks),
      });
      if (!result.ok) {
        res.status(statusFromBridgeCode(result.code)).json(result);
        return;
      }
      res.json(result.data);
    } catch (err) {
      handleRouteError(res, err, 'Failed to hash file.');
    }
  });

  app.post('/api/scan', async (req, res) => {
    try {
      const { directory, baselineName, followSymlinks } = req.body ?? {};
      if (typeof directory !== 'string' || !directory.trim() || directory.length > 4096) {
        res.status(400).json({ ok: false, error: 'A valid target directory is required.' });
        return;
      }
      if (typeof baselineName !== 'string' || !baselineName.trim() || baselineName.length > 128) {
        res.status(400).json({ ok: false, error: 'A valid baseline name is required.' });
        return;
      }
      const result = await callFileGuardBridge({
        action: 'run_scan',
        directory,
        baseline_name: baselineName,
        follow_symlinks:
          followSymlinks === undefined || followSymlinks === null
            ? null
            : Boolean(followSymlinks),
      });
      if (!result.ok) {
        res.status(statusFromBridgeCode(result.code)).json(result);
        return;
      }
      res.json(result.data);
    } catch (err) {
      handleRouteError(res, err, 'Failed to run integrity scan.');
    }
  });

  app.get('/api/history', async (req, res) => {
    try {
      const status = typeof req.query.status === 'string' ? req.query.status : undefined;
      if (status !== undefined && !ALLOWED_SCAN_STATUS_FILTERS.has(status)) {
        res.status(400).json({
          ok: false,
          code: 'VALIDATION_ERROR',
          error: 'Status filter must be one of: all, clean, changes_detected, completed_with_warnings.',
        });
        return;
      }
      const search = typeof req.query.search === 'string' ? req.query.search.slice(0, 256) : undefined;
      const parsedLimit = typeof req.query.limit === 'string' ? Number(req.query.limit) : 100;
      const limit = Number.isFinite(parsedLimit)
        ? Math.max(1, Math.min(Math.trunc(parsedLimit), 500))
        : 100;
      const result = await callFileGuardBridge({
        action: 'list_scans',
        status,
        search,
        limit,
      });
      if (!result.ok) {
        res.status(statusFromBridgeCode(result.code)).json(result);
        return;
      }
      res.json(result.data);
    } catch (err) {
      handleRouteError(res, err, 'Failed to load scan history.');
    }
  });

  app.get('/api/history/:id', async (req, res) => {
    try {
      const scanId = Number(req.params.id);
      if (!Number.isInteger(scanId) || scanId <= 0) {
        res.status(400).json({ ok: false, error: 'Invalid scan ID.' });
        return;
      }
      const result = await callFileGuardBridge({
        action: 'get_scan',
        scan_id: scanId,
      });
      if (!result.ok) {
        res.status(statusFromBridgeCode(result.code)).json(result);
        return;
      }
      res.json(result.data);
    } catch (err) {
      handleRouteError(res, err, 'Failed to load scan details.');
    }
  });

  app.delete('/api/history/:id', async (req, res) => {
    try {
      const scanId = Number(req.params.id);
      if (!Number.isInteger(scanId) || scanId <= 0) {
        res.status(400).json({ ok: false, error: 'Invalid scan ID.' });
        return;
      }
      const result = await callFileGuardBridge({
        action: 'delete_scan',
        scan_id: scanId,
      });
      if (!result.ok) {
        res.status(statusFromBridgeCode(result.code)).json(result);
        return;
      }
      res.json(result.data);
    } catch (err) {
      handleRouteError(res, err, 'Failed to delete scan record.');
    }
  });

  app.post('/api/history/clear', async (req, res) => {
    try {
      const { confirm } = req.body ?? {};
      const result = await callFileGuardBridge({
        action: 'clear_history',
        confirm: Boolean(confirm),
      });
      if (!result.ok) {
        res.status(statusFromBridgeCode(result.code)).json(result);
        return;
      }
      res.json(result.data);
    } catch (err) {
      handleRouteError(res, err, 'Failed to clear scan history.');
    }
  });

  app.post('/api/reports/export', async (req, res) => {
    try {
      const { format, scanId, report, saveToDisk } = req.body ?? {};
      if (typeof format !== 'string' || !['json', 'csv'].includes(format.trim().toLowerCase())) {
        res.status(400).json({
          ok: false,
          code: 'VALIDATION_ERROR',
          error: "Export format must be 'json' or 'csv'.",
        });
        return;
      }
      const normalizedScanId =
        typeof scanId === 'number' && Number.isInteger(scanId) && scanId > 0 ? scanId : null;

      const result = await callFileGuardBridge({
        action: 'export_report',
        format,
        scan_id: normalizedScanId,
        report: normalizedScanId === null ? (report ?? null) : null,
        save_to_disk: Boolean(saveToDisk),
      });
      if (!result.ok) {
        res.status(statusFromBridgeCode(result.code)).json(result);
        return;
      }
      res.json(result.data);
    } catch (err) {
      handleRouteError(res, err, 'Failed to export report.');
    }
  });

  app.use('/api', (_req, res) => {
    res.status(404).json({ ok: false, code: 'NOT_FOUND', error: 'API endpoint not found.' });
  });

  app.use((err: unknown, req: Request, res: Response, next: NextFunction) => {
    if (res.headersSent) {
      next(err);
      return;
    }
    const bodyErr = err as { type?: string; status?: number; statusCode?: number };
    const status = bodyErr?.status ?? bodyErr?.statusCode;
    if (bodyErr?.type === 'entity.too.large' || status === 413) {
      res.status(413).json({
        ok: false,
        code: 'PAYLOAD_TOO_LARGE',
        error: 'Request payload exceeds the maximum allowed size.',
      });
      return;
    }
    if (
      bodyErr?.type === 'entity.parse.failed' ||
      (err instanceof SyntaxError && status === 400)
    ) {
      res.status(400).json({
        ok: false,
        code: 'VALIDATION_ERROR',
        error: 'Malformed JSON request body.',
      });
      return;
    }
    if (req.path.startsWith('/api/')) {
      handleRouteError(res, err, 'Unexpected API error.');
      return;
    }
    next(err);
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    const indexHtmlPath = path.join(distDir, 'index.html');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      if (!fs.existsSync(indexHtmlPath)) {
        res.status(503).json({
          ok: false,
          error: 'Frontend build artifacts are missing. Run npm run build first.',
        });
        return;
      }
      res.sendFile(indexHtmlPath);
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`FileGuard web console running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
