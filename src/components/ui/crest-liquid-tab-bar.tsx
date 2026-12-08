import { useRef, type KeyboardEvent } from 'react';
import type { LucideIcon } from 'lucide-react';

export type CrestItem = {
  label: string;
  shortLabel?: string;
  icon: LucideIcon;
};

export type CrestTabBarProps = {
  items: CrestItem[];
  activeIndex: number | null;
  onChange: (index: number) => void;
  ariaLabel?: string;
  className?: string;
};

export default function CrestTabBar({
  items,
  activeIndex,
  onChange,
  ariaLabel = 'Primary navigation',
  className = '',
}: CrestTabBarProps) {
  const itemRefs = useRef<(HTMLButtonElement | null)[]>([]);

  const handleKeyDown = (e: KeyboardEvent<HTMLButtonElement>, index: number) => {
    if (items.length === 0) return;

    let targetIndex: number | null = null;
    if (e.key === 'ArrowRight') {
      targetIndex = (index + 1) % items.length;
    } else if (e.key === 'ArrowLeft') {
      targetIndex = (index - 1 + items.length) % items.length;
    } else if (e.key === 'Home') {
      targetIndex = 0;
    } else if (e.key === 'End') {
      targetIndex = items.length - 1;
    }

    if (targetIndex === null) return;
    e.preventDefault();
    itemRefs.current[targetIndex]?.focus();
    onChange(targetIndex);
  };

  return (
    <nav
      aria-label={ariaLabel}
      className={`w-full sm:w-auto max-w-full rounded-2xl bg-[#07080D] border border-[#EEF0F5]/14 shadow-[0_12px_32px_-12px_rgba(0,0,0,0.6)] overflow-hidden ${className}`}
    >
      <ul
        className="grid sm:flex m-0 px-1.5 sm:px-2.5 sm:gap-1 list-none"
        style={{
          gridTemplateColumns: `repeat(${Math.max(items.length, 1)}, minmax(0, 1fr))`,
        }}
      >
        {items.map(({ label, shortLabel, icon: Icon }, i) => {
          const isCurrent = activeIndex === i;
          return (
            <li key={label} className="flex min-w-0">
              <button
                ref={(el) => {
                  itemRefs.current[i] = el;
                }}
                type="button"
                title={label}
                aria-label={label}
                aria-current={isCurrent ? 'page' : undefined}
                onClick={() => {
                  if (!isCurrent) {
                    onChange(i);
                  }
                }}
                onKeyDown={(e) => handleKeyDown(e, i)}
                className={`relative flex flex-col items-center justify-center gap-1 w-full sm:w-auto min-w-[44px] sm:min-w-[96px] min-h-[52px] sm:min-h-[54px] px-0.5 py-1.5 sm:px-3 sm:py-2 rounded-xl text-[11px] sm:text-xs font-medium transition-colors cursor-pointer touch-manipulation focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-[#00E5FF] ${
                  isCurrent
                    ? 'text-[#00E5FF] bg-[#1A1E28]/80'
                    : 'text-[#A3A9B8] hover:text-[#EEF0F5] hover:bg-[#EEF0F5]/5'
                }`}
              >
                <Icon
                  className="w-[18px] h-[18px] shrink-0"
                  strokeWidth={1.5}
                  aria-hidden="true"
                />
                <span
                  aria-hidden="true"
                  className="block max-w-full truncate leading-[1.15] tracking-[-0.01em] sm:tracking-normal"
                >
                  <span className="sm:hidden">{shortLabel ?? label}</span>
                  <span className="hidden sm:inline">{label}</span>
                </span>
                {isCurrent && (
                  <span
                    aria-hidden="true"
                    className="absolute bottom-0 left-3 right-3 h-0.5 rounded-full bg-[#00E5FF]"
                  />
                )}
              </button>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}
