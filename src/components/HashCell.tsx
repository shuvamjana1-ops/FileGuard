import { useEffect, useRef, useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { truncateHash } from '../utils/format';

interface HashCellProps {
  hash: string | null | undefined;
  tone?: 'primary' | 'secondary' | 'accent';
  head?: number;
  tail?: number;
}

export function HashCell({
  hash,
  tone = 'secondary',
  head = 12,
  tail = 8,
}: HashCellProps) {
  const [expanded, setExpanded] = useState(false);
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  if (!hash) {
    return <span className="font-mono text-[#8D95A8]">—</span>;
  }

  const toneClass =
    tone === 'accent'
      ? 'text-[#00E5FF]'
      : tone === 'primary'
        ? 'text-[#EEF0F5]'
        : 'text-[#A3A9B8]';

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(hash);
      setCopied(true);
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
      timerRef.current = window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard may be unavailable in restricted contexts.
    }
  };

  return (
    <div className="inline-flex items-center gap-1 max-w-full">
      <button
        type="button"
        onClick={() => setExpanded((prev) => !prev)}
        aria-expanded={expanded}
        aria-label={expanded ? 'Collapse SHA-256 digest' : 'Expand full SHA-256 digest'}
        className={`min-h-11 px-2 py-2 rounded-md text-left font-mono text-xs ${toneClass} ${
          expanded ? 'break-all' : 'whitespace-nowrap'
        } cursor-pointer transition-colors duration-150 hover:bg-[#1A1E28] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]`}
      >
        {expanded ? hash : truncateHash(hash, head, tail)}
      </button>
      <button
        type="button"
        onClick={() => void handleCopy()}
        aria-label={copied ? 'SHA-256 digest copied' : 'Copy full SHA-256 digest'}
        className="min-h-11 min-w-11 inline-flex items-center justify-center rounded-md text-[#A3A9B8] hover:text-[#EEF0F5] hover:bg-[#1A1E28] cursor-pointer transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF] shrink-0"
      >
        {copied ? (
          <Check className="w-4 h-4 text-[#10B981]" strokeWidth={1.5} aria-hidden="true" />
        ) : (
          <Copy className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
        )}
      </button>
    </div>
  );
}
