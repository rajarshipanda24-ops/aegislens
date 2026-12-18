import { useEffect, useState } from 'react';
import CommunityView from './components/CommunityView';
import HistoryView from './components/HistoryView';
import InspectorView from './components/InspectorView';
import ReportIssueView from './components/ReportIssueView';
import SecurityLatticeCanvas from './components/SecurityLatticeCanvas';
import TopBar, { type AppTab } from './components/TopBar';
import type {
  CommunityReview,
  IssueReport,
  RiskVerdict,
  ScanReport,
  ScanType,
} from './types/forensics';

const STORAGE_KEYS = {
  history: 'aegislens_scan_history_v1',
  reviews: 'aegislens_community_reviews_v1',
  issues: 'aegislens_issue_reports_v1',
};

function readStorage<T>(key: string): T[] | null {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as T[]) : null;
  } catch {
    return null;
  }
}

function writeStorage<T>(key: string, items: T[]) {
  try {
    localStorage.setItem(key, JSON.stringify(items));
  } catch {
    // Ignore quota errors
  }
}

export default function App() {
  const [activeTab, setActiveTab] = useState<AppTab>('inspector');
  const [activeReport, setActiveReport] = useState<ScanReport | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [history, setHistory] = useState<ScanReport[]>(
    () => readStorage<ScanReport>(STORAGE_KEYS.history) ?? []
  );
  const [reviews, setReviews] = useState<CommunityReview[]>(
    () => readStorage<CommunityReview>(STORAGE_KEYS.reviews) ?? []
  );
  const [issues, setIssues] = useState<IssueReport[]>(
    () => readStorage<IssueReport>(STORAGE_KEYS.issues) ?? []
  );
  const [threatIntelConfigured, setThreatIntelConfigured] = useState(false);
  const [aiSummaryConfigured, setAiSummaryConfigured] = useState(false);
  const [draftReview, setDraftReview] = useState<{
    target: string;
    type: ScanType;
    verdict: RiskVerdict;
  } | null>(null);
  const [draftIssueTarget, setDraftIssueTarget] = useState<string | null>(null);

  useEffect(() => {
    let active = true;

    async function bootstrap() {
      try {
        const [capRes, histRes, revRes, issRes] = await Promise.all([
          fetch('/api/capabilities'),
          fetch('/api/history'),
          fetch('/api/reviews'),
          fetch('/api/issues'),
        ]);

        if (!active) return;

        if (capRes.ok) {
          const caps = (await capRes.json()) as {
            threatIntelConfigured?: boolean;
            aiSummaryConfigured?: boolean;
          };
          setThreatIntelConfigured(Boolean(caps.threatIntelConfigured));
          setAiSummaryConfigured(Boolean(caps.aiSummaryConfigured));
        }

        if (histRes.ok) {
          const data = (await histRes.json()) as { items?: ScanReport[] };
          const serverItems = data.items ?? [];
          setHistory((prev) => {
            if (prev.length > 0) return prev;
            writeStorage(STORAGE_KEYS.history, serverItems);
            return serverItems;
          });
        }

        if (revRes.ok) {
          const data = (await revRes.json()) as { items?: CommunityReview[] };
          const serverItems = data.items ?? [];
          setReviews((prev) => {
            if (prev.length > 0) return prev;
            writeStorage(STORAGE_KEYS.reviews, serverItems);
            return serverItems;
          });
        }

        if (issRes.ok) {
          const data = (await issRes.json()) as { items?: IssueReport[] };
          const serverItems = data.items ?? [];
          setIssues((prev) => {
            if (prev.length > 0) return prev;
            writeStorage(STORAGE_KEYS.issues, serverItems);
            return serverItems;
          });
        }
      } catch {
        // Offline / local fallback already handled via localStorage
      }
    }

    void bootstrap();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    document.body.dataset.verdict = activeReport?.verdict ?? 'idle';
  }, [activeReport]);

  function handleScanComplete(report: ScanReport) {
    setActiveReport(report);
    setHistory((prev) => {
      const next = [report, ...prev.filter((p) => p.id !== report.id)].slice(0, 50);
      writeStorage(STORAGE_KEYS.history, next);
      return next;
    });

    if (aiSummaryConfigured && !report.aiSummary) {
      void fetch('/api/scan/brief', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ report }),
      })
        .then((res) => (res.ok ? res.json() : null))
        .then((data: { aiSummary?: string | null } | null) => {
          if (!data?.aiSummary) return;
          const summary = data.aiSummary;
          setActiveReport((curr) =>
            curr && curr.id === report.id ? { ...curr, aiSummary: summary } : curr
          );
          setHistory((prev) => {
            const next = prev.map((item) =>
              item.id === report.id ? { ...item, aiSummary: summary } : item
            );
            writeStorage(STORAGE_KEYS.history, next);
            return next;
          });
        })
        .catch(() => undefined);
    }
  }

  function handleDeleteHistory(id: string) {
    void fetch(`/api/history/${encodeURIComponent(id)}`, { method: 'DELETE' }).catch(
      () => undefined
    );
    setHistory((prev) => {
      const next = prev.filter((item) => item.id !== id);
      writeStorage(STORAGE_KEYS.history, next);
      return next;
    });
    if (activeReport?.id === id) {
      setActiveReport(null);
    }
  }

  function handleClearHistory() {
    setHistory([]);
    writeStorage(STORAGE_KEYS.history, []);
    setActiveReport(null);
  }

  function handleAddReview(review: CommunityReview) {
    setReviews((prev) => {
      const next = [review, ...prev].slice(0, 50);
      writeStorage(STORAGE_KEYS.reviews, next);
      return next;
    });
  }

  function handleAddIssue(issue: IssueReport) {
    setIssues((prev) => {
      const next = [issue, ...prev].slice(0, 50);
      writeStorage(STORAGE_KEYS.issues, next);
      return next;
    });
  }

  return (
    <div className="relative min-h-screen flex flex-col bg-[#070B14] text-slate-100">
      <SecurityLatticeCanvas
        activeVerdict={activeReport?.verdict ?? null}
        isScanning={isScanning}
      />

      <div className="relative z-10 flex min-h-screen flex-col">
        <TopBar
          activeTab={activeTab}
          onNavigate={(tab) => setActiveTab(tab)}
          onNewScan={() => {
            setActiveReport(null);
            setActiveTab('inspector');
          }}
        />

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-8 sm:px-6 sm:py-10">
          {activeTab === 'inspector' && (
            <InspectorView
              activeReport={activeReport}
              threatIntelConfigured={threatIntelConfigured}
              onScanComplete={handleScanComplete}
              onScanningChange={setIsScanning}
              onDraftReview={(report) => {
                setDraftReview({
                  target: report.target,
                  type: report.type,
                  verdict: report.verdict,
                });
                setActiveTab('community');
              }}
              onDraftIssue={(report) => {
                setDraftIssueTarget(report.target);
                setActiveTab('issues');
              }}
            />
          )}

          {activeTab === 'history' && (
            <HistoryView
              history={history}
              onSelectReport={(report) => {
                setActiveReport(report);
                setActiveTab('inspector');
              }}
              onDeleteReport={handleDeleteHistory}
              onClearHistory={handleClearHistory}
              onStartNewScan={() => {
                setActiveReport(null);
                setActiveTab('inspector');
              }}
            />
          )}

          {activeTab === 'community' && (
            <CommunityView
              reviews={reviews}
              draftTarget={draftReview}
              onAddReview={handleAddReview}
            />
          )}

          {activeTab === 'issues' && (
            <ReportIssueView
              issues={issues}
              draftTarget={draftIssueTarget}
              onAddIssue={handleAddIssue}
            />
          )}
        </main>

        <footer className="border-t border-slate-800/80 bg-[#070B14]/90">
          <div className="mx-auto flex max-w-6xl flex-col gap-2 px-4 py-4 text-xs text-slate-500 sm:flex-row sm:items-center sm:justify-between sm:px-6">
            <span>AegisLens Threat Forensics</span>
            <div className="flex items-center gap-4">
              <button
                type="button"
                onClick={() => setActiveTab('community')}
                className="hover:text-slate-300 transition-colors"
              >
                Community Feed
              </button>
              <button
                type="button"
                onClick={() => setActiveTab('issues')}
                className="hover:text-slate-300 transition-colors"
              >
                Report Discrepancy
              </button>
            </div>
          </div>
        </footer>
      </div>
    </div>
  );
}
