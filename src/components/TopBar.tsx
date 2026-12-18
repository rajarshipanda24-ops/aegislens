export type AppTab = 'inspector' | 'history' | 'community' | 'issues';

interface TopBarProps {
  activeTab: AppTab;
  onNavigate: (tab: AppTab) => void;
  onNewScan: () => void;
}

const NAV_ITEMS: Array<{ id: AppTab; label: string }> = [
  { id: 'inspector', label: 'Inspector' },
  { id: 'history', label: 'Scan History' },
  { id: 'community', label: 'Community' },
  { id: 'issues', label: 'Report Issue' },
];

export default function TopBar({ activeTab, onNavigate, onNewScan }: TopBarProps) {
  return (
    <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-[#070B14]/95">
      <div className="mx-auto flex max-w-6xl items-center justify-between gap-3 md:gap-8 px-3 py-3.5 sm:px-6">
        <button
          type="button"
          onClick={() => onNavigate('inspector')}
          className="font-display text-base sm:text-lg font-semibold tracking-tight text-slate-100 whitespace-nowrap shrink-0 hover:text-sky-300 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400 rounded"
        >
          AegisLens
        </button>

        <nav
          aria-label="Primary navigation"
          className="flex items-center gap-2.5 sm:gap-6 overflow-x-auto"
        >
          {NAV_ITEMS.map((item) => {
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onNavigate(item.id)}
                aria-current={isActive ? 'page' : undefined}
                className={`relative py-1 text-[11px] sm:text-sm font-medium whitespace-nowrap shrink-0 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400 rounded ${
                  isActive
                    ? 'text-sky-300'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                {item.label}
                {isActive && (
                  <span
                    aria-hidden="true"
                    className="absolute inset-x-0 -bottom-[15px] h-0.5 bg-sky-400"
                  />
                )}
              </button>
            );
          })}
        </nav>

        <div className="hidden sm:flex items-center shrink-0">
          <button
            type="button"
            onClick={onNewScan}
            className="rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 whitespace-nowrap shrink-0 hover:bg-sky-400 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-300"
          >
            New Scan
          </button>
        </div>
      </div>
    </header>
  );
}
