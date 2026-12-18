import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import type { RiskVerdict, ScanReport } from '../types/forensics';

interface HistoryViewProps {
  history: ScanReport[];
  onSelectReport: (report: ScanReport) => void;
  onDeleteReport: (id: string) => void;
  onClearHistory: () => void;
  onStartNewScan: () => void;
}

const VERDICT_STYLES: Record<
  RiskVerdict,
  { text: string; Icon: typeof ShieldCheck }
> = {
  Safe: { text: 'text-emerald-400', Icon: ShieldCheck },
  Suspicious: { text: 'text-amber-400', Icon: AlertTriangle },
  Malicious: { text: 'text-rose-400', Icon: ShieldAlert },
};

export default function HistoryView({
  history,
  onSelectReport,
  onDeleteReport,
  onClearHistory,
  onStartNewScan,
}: HistoryViewProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<'All' | RiskVerdict>('All');

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return history.filter((item) => {
      if (verdictFilter !== 'All' && item.verdict !== verdictFilter) return false;
      if (!q) return true;
      return (
        item.target.toLowerCase().includes(q) ||
        item.type.toLowerCase().includes(q) ||
        item.threatIntel.provider.toLowerCase().includes(q)
      );
    });
  }, [history, searchQuery, verdictFilter]);

  return (
    <section className="rounded-xl border border-slate-800 bg-[#0D1322]/94 p-6 sm:p-8 space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="space-y-1.5">
          <h1 className="font-display text-2xl sm:text-3xl font-semibold tracking-tight text-slate-100">
            Scan History
          </h1>
          <p className="text-sm text-slate-300">
            Select any previous inspection to reopen its full structural forensics and threat-intelligence report.
          </p>
        </div>

        {history.length > 0 && (
          <button
            type="button"
            onClick={onClearHistory}
            className="self-start rounded-lg border border-slate-700 bg-[#070B14] px-3.5 py-2 text-xs font-medium text-slate-300 whitespace-nowrap hover:bg-slate-800 transition-colors"
          >
            Clear History
          </button>
        )}
      </div>

      {/* Filter & Search Bar */}
      <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
        <div className="relative flex-1 max-w-md">
          <Search
            className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
            aria-hidden="true"
          />
          <input
            type="search"
            aria-label="Filter scan history"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search by URL, PDF filename, or provider…"
            className="w-full rounded-lg border border-slate-700 bg-[#070B14] pl-10 pr-4 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-400 focus:outline-none focus:ring-1 focus:ring-sky-400"
          />
        </div>

        <div
          role="group"
          aria-label="Filter by verdict"
          className="inline-flex rounded-lg border border-slate-800 bg-[#070B14] p-1 self-start"
        >
          {(['All', 'Safe', 'Suspicious', 'Malicious'] as const).map((option) => (
            <button
              key={option}
              type="button"
              onClick={() => setVerdictFilter(option)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap transition-colors ${
                verdictFilter === option
                  ? 'bg-slate-800 text-sky-300'
                  : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              {option}
            </button>
          ))}
        </div>
      </div>

      {/* Populated Table or Empty State */}
      {filtered.length === 0 ? (
        <div className="rounded-lg border border-slate-800 bg-[#070B14] px-6 py-12 text-center space-y-3">
          <p className="text-sm font-medium text-slate-200">
            {history.length === 0
              ? 'No scan history recorded yet.'
              : 'No scans match your current filter.'}
          </p>
          <p className="text-xs text-slate-400">
            {history.length === 0
              ? 'Run a URL or PDF inspection to begin building your forensic log.'
              : 'Clear your search query or switch the verdict filter to view earlier scans.'}
          </p>
          <button
            type="button"
            onClick={history.length === 0 ? onStartNewScan : () => {
              setSearchQuery('');
              setVerdictFilter('All');
            }}
            className="mt-2 rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 transition-colors"
          >
            {history.length === 0 ? 'Start First Scan' : 'Reset Filters'}
          </button>
        </div>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-slate-800 bg-[#070B14]">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-800 text-xs text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Target</th>
                <th className="px-4 py-3 font-medium">Type</th>
                <th className="px-4 py-3 font-medium">Verdict</th>
                <th className="px-4 py-3 font-medium text-right">Risk Score</th>
                <th className="px-4 py-3 font-medium">Scanned</th>
                <th className="px-4 py-3 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {filtered.map((item) => {
                const meta = VERDICT_STYLES[item.verdict];
                return (
                  <tr
                    key={item.id}
                    className="hover:bg-slate-900/70 transition-colors"
                  >
                    <td className="px-4 py-3 max-w-xs">
                      <button
                        type="button"
                        onClick={() => onSelectReport(item)}
                        className="text-left font-mono text-xs text-slate-100 hover:text-sky-300 truncate block w-full"
                      >
                        {item.target}
                      </button>
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-400 uppercase font-mono whitespace-nowrap">
                      {item.type}
                    </td>
                    <td className="px-4 py-3 text-xs whitespace-nowrap">
                      <span className={`inline-flex items-center gap-1.5 font-medium ${meta.text}`}>
                        <meta.Icon className="h-3.5 w-3.5" aria-hidden="true" />
                        {item.verdict}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-xs text-slate-200 tabular-nums whitespace-nowrap">
                      {item.riskScore}/100
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-400 whitespace-nowrap">
                      {new Date(item.timestamp).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => onSelectReport(item)}
                          className="rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800 transition-colors"
                        >
                          Open Report
                        </button>
                        <button
                          type="button"
                          onClick={() => onDeleteReport(item.id)}
                          aria-label={`Delete '${item.target}'`}
                          className="rounded border border-slate-800 p-1.5 text-slate-400 hover:text-rose-400 hover:border-rose-500/40 transition-colors"
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
