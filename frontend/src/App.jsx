import { useState, useEffect, useLayoutEffect, useCallback, useRef, memo, lazy, Suspense } from 'react';
import {
  Shield,
  ShieldAlert,
  Activity,
  Search,
  FileText,
  History,
  LayoutDashboard,
  Network,
  Link2,
  Radar,
  Settings,
  LogOut,
  Bell,
  HelpCircle,
  Play,
  ChevronDown,
  ChevronUp,
  Copy,
  Check,
  Download,
  Menu,
  X,
  Lock,
  RefreshCw,
  Inbox,
  Fingerprint,
} from 'lucide-react';
import { motion, AnimatePresence } from 'framer-motion';
import ActivitySidebar from './components/ActivitySidebar';
import Auth from './components/Auth';
import BeginnerGuideModal from './components/BeginnerGuideModal';
import ResetPasswordModal from './components/ResetPasswordModal';
import ThemeSelector from './components/ThemeSelector';
import { getHistory, clearHistory, HISTORY_PAGE_SIZE } from './utils/historyManager';
import { supabase } from './utils/supabaseClient';

const INACTIVITY_TIMEOUT_MS = 30 * 60 * 1000; // 30 minutes
const BEGINNER_GUIDE_ACKNOWLEDGED_KEY = 'cypher-beginner-guide-acknowledged';
const THEME_STORAGE_KEY = 'cypher-color-theme';
const AVAILABLE_THEMES = ['dark', 'light', 'colorblind'];

function getInitialBeginnerGuideState() {
  try {
    const acknowledged =
      window.localStorage.getItem(BEGINNER_GUIDE_ACKNOWLEDGED_KEY) === 'true';
    return { isOpen: !acknowledged, isRequired: !acknowledged };
  } catch (error) {
    console.warn('Unable to read beginner guide preference:', error);
    return { isOpen: true, isRequired: true };
  }
}

function getInitialTheme() {
  try {
    const savedTheme = window.localStorage.getItem(THEME_STORAGE_KEY);
    return AVAILABLE_THEMES.includes(savedTheme) ? savedTheme : 'dark';
  } catch (error) {
    console.warn('Unable to read color theme preference:', error);
    return 'dark';
  }
}

const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'network', label: 'Network Diagnostics', icon: Network },
  { id: 'scanner', label: 'URL Scanner', icon: Link2 },
  { id: 'osint', label: 'OSINT Recon', icon: Radar },
  { id: 'logs', label: 'SIEM Log Analyzer', icon: FileText },
  { id: 'response', label: 'DFIR & Response', icon: Fingerprint },
];

const VIEW_LABELS = {
  overview: 'Security Operations Workbench',
  network: 'Network Diagnostics & Triage',
  scanner: 'URL Threat Scanner',
  osint: 'OSINT Reconnaissance',
  logs: 'SIEM Log Analyzer',
  response: 'DFIR & Response',
};

const MODULE_COMPONENTS = {
  network: memo(lazy(() => import('./components/NetworkTool'))),
  scanner: memo(lazy(() => import('./components/ScannerTool'))),
  osint: memo(lazy(() => import('./components/OsintTool'))),
  logs: memo(lazy(() => import('./components/LogAnalyzer'))),
  response: memo(lazy(() => import('./components/ResponseWorkbench'))),
};

const SEVERITY_BADGES = {
  CRITICAL: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
  HIGH: 'bg-orange-500/15 text-orange-300 border-orange-500/35',
  MEDIUM: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  CLEAN: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
};

function inferSeverity(item) {
  const text = `${item.summary || ''} ${item.action || ''}`.toLowerCase();
  if (
    text.includes('critical') ||
    text.includes('sql') ||
    text.includes('compromised')
  ) {
    return 'CRITICAL';
  }
  if (
    text.includes('high') ||
    text.includes('phishing') ||
    text.includes('malware') ||
    text.includes('brute')
  ) {
    return 'HIGH';
  }
  if (
    text.includes('suspicious') ||
    text.includes('warning') ||
    text.includes('medium') ||
    text.includes('threat(s)')
  ) {
    const match = text.match(/found\s+(\d+)\s+threat/);
    if (match && Number(match[1]) === 0) return 'CLEAN';
    return 'MEDIUM';
  }
  return 'CLEAN';
}

function getUserDisplay(user) {
  const fullName =
    user?.user_metadata?.full_name ||
    user?.user_metadata?.name ||
    user?.email?.split('@')[0] ||
    'Analyst';
  const parts = fullName.trim().split(/\s+/);
  const initials =
    parts.length >= 2
      ? `${parts[0][0]}${parts[1][0]}`.toUpperCase()
      : fullName.slice(0, 2).toUpperCase();
  return { name: parts[0], initials, email: user?.email || '' };
}

function formatTimestamp(isoString) {
  if (!isoString) return 'Unknown time';
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return 'Unknown time';
  return date.toLocaleString([], {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function normalizeHistoryItem(item) {
  return {
    id: item.id,
    target: item.target || 'Unknown target',
    action: item.action || item.module || 'Scan',
    moduleName: item.module || 'System',
    severity: inferSeverity(item),
    summary: item.summary || 'Scan completed',
    createdAt: item.created_at,
    rawPayload: item.full_result || item.fullResult || item,
  };
}

export default function App() {
  const [session, setSession] = useState(null);
  const [activeView, setActiveView] = useState('overview');
  const [visitedViews, setVisitedViews] = useState(['overview']);
  const [isMobileNavOpen, setIsMobileNavOpen] = useState(false);
  const [isSidebarOpen, setIsSidebarOpen] = useState(false);
  const [historyData, setHistoryData] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyHasMore, setHistoryHasMore] = useState(false);
  const [historyError, setHistoryError] = useState('');
  const [historyFetchedAt, setHistoryFetchedAt] = useState(0);
  const [sessionExpiredMsg, setSessionExpiredMsg] = useState('');
  const [isResetPasswordOpen, setIsResetPasswordOpen] = useState(() =>
    window.location.hash.includes('type=recovery')
  );
  const [beginnerGuide, setBeginnerGuide] = useState(getInitialBeginnerGuideState);
  const [theme, setTheme] = useState(getInitialTheme);

  // Workbench UI state
  const [globalSearch, setGlobalSearch] = useState('');
  const [quickTarget, setQuickTarget] = useState('');
  const [isPayloadOpen, setIsPayloadOpen] = useState(true);
  const [showRawJson, setShowRawJson] = useState(false);
  const [copiedPayload, setCopiedPayload] = useState(false);

  const lastActivityRef = useRef(0);
  const historyRequestIdRef = useRef(0);
  const historyFiltersRef = useRef({ fromDate: '', toDate: '' });
  const currentUserIdRef = useRef(null);

  useLayoutEffect(() => {
    document.documentElement.dataset.cypherTheme = theme;
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch (error) {
      console.warn('Unable to save color theme preference:', error);
    }
  }, [theme]);

  const activateView = useCallback((view) => {
    setActiveView(view);
    setVisitedViews((current) =>
      current.includes(view) ? current : [...current, view]
    );
  }, []);

  const applySession = useCallback((nextSession) => {
    const nextUserId = nextSession?.user?.id || null;
    if (currentUserIdRef.current !== nextUserId) {
      currentUserIdRef.current = nextUserId;
      historyRequestIdRef.current += 1;
      historyFiltersRef.current = { fromDate: '', toDate: '' };
      setHistoryData([]);
      setHistoryHasMore(false);
      setHistoryError('');
      setHistoryFetchedAt(0);
    }
    setSession(nextSession);
  }, []);

  const openBeginnerGuide = useCallback(() => {
    setBeginnerGuide({ isOpen: true, isRequired: false });
  }, []);

  const acknowledgeBeginnerGuide = useCallback(() => {
    try {
      window.localStorage.setItem(BEGINNER_GUIDE_ACKNOWLEDGED_KEY, 'true');
    } catch (error) {
      console.warn('Unable to save beginner guide preference:', error);
    }
    setBeginnerGuide({ isOpen: false, isRequired: false });
  }, []);

  const handleInactivityLogout = useCallback(async () => {
    await supabase.auth.signOut();
    applySession(null);
    setHistoryData([]);
    setHistoryHasMore(false);
    activateView('overview');
    setIsSidebarOpen(false);
    setSessionExpiredMsg(
      'Security policy enforced: Session expired due to 30 minutes of inactivity.'
    );
  }, [activateView, applySession]);

  const recordActivity = useCallback(() => {
    lastActivityRef.current = Date.now();
  }, []);

  const fetchUserHistory = useCallback(async (options = {}) => {
    const userId = session?.user?.id;
    if (!userId) return;

    const filters = {
      fromDate: options.fromDate ?? historyFiltersRef.current.fromDate,
      toDate: options.toDate ?? historyFiltersRef.current.toDate,
    };
    historyFiltersRef.current = filters;
    const offset = options.offset ?? 0;
    const requestId = ++historyRequestIdRef.current;
    setHistoryLoading(true);
    try {
      const data = await getHistory(userId, { ...filters, offset });
      if (requestId !== historyRequestIdRef.current) return;
      setHistoryData((current) =>
        offset === 0 ? data : [...current, ...data]
      );
      setHistoryHasMore(data.length === HISTORY_PAGE_SIZE);
      setHistoryError('');
      setHistoryFetchedAt(Date.now());
    } catch (error) {
      if (requestId !== historyRequestIdRef.current) return;
      console.error('Unable to load investigation history:', error);
      setHistoryError('Could not load history. Check your connection and try again.');
    } finally {
      if (requestId === historyRequestIdRef.current) setHistoryLoading(false);
    }
  }, [session?.user?.id]);

  const handleHistoryDateFilter = useCallback(
    ({ fromDate, toDate }) => fetchUserHistory({ fromDate, toDate, offset: 0 }),
    [fetchUserHistory]
  );

  const handleLoadMoreHistory = useCallback(
    () => fetchUserHistory({ offset: historyData.length }),
    [fetchUserHistory, historyData.length]
  );

  // Auth & Password Recovery listeners
  useEffect(() => {
    supabase.auth.getSession().then(({ data: { session: currentSession } }) => {
      applySession(currentSession);
    });

    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((event, newSession) => {
      if (event === 'PASSWORD_RECOVERY') {
        setIsResetPasswordOpen(true);
      }
      applySession(newSession);
    });

    return () => subscription.unsubscribe();
  }, [applySession]);

  // 30-Minute Inactivity Watcher
  useEffect(() => {
    if (!session) return;

    lastActivityRef.current = Date.now();
    const activityEvents = ['mousedown', 'mousemove', 'keydown', 'scroll', 'touchstart', 'click'];
    activityEvents.forEach((event) => {
      window.addEventListener(event, recordActivity, { passive: true });
    });

    const inactivityInterval = setInterval(() => {
      if (Date.now() - lastActivityRef.current >= INACTIVITY_TIMEOUT_MS) {
        handleInactivityLogout();
      }
    }, 15000);

    return () => {
      activityEvents.forEach((event) => {
        window.removeEventListener(event, recordActivity);
      });
      clearInterval(inactivityInterval);
    };
  }, [session, handleInactivityLogout, recordActivity]);

  // Sync history on login, when returning to overview, and when opening the drawer
  useEffect(() => {
    if (session?.user?.id && (activeView === 'overview' || isSidebarOpen)) {
      let cancelled = false;
      Promise.resolve().then(() => {
        if (!cancelled) fetchUserHistory();
      });
      return () => {
        cancelled = true;
      };
    }
  }, [session?.user?.id, activeView, isSidebarOpen, fetchUserHistory]);

  const handleClearHistory = async () => {
    if (session?.user?.id) {
      await clearHistory(session.user.id);
      setHistoryData([]);
      setHistoryHasMore(false);
    }
  };

  const handleLogout = async () => {
    setSessionExpiredMsg('');
    setHistoryData([]);
    activateView('overview');
    setIsSidebarOpen(false);
    await supabase.auth.signOut();
    applySession(null);
  };

  const mapModuleToView = (moduleName) => {
    const map = {
      network: 'network',
      osint: 'osint',
      logs: 'logs',
      'log analyzer': 'logs',
      scanner: 'scanner',
      'url scanner': 'scanner',
    };
    return map[moduleName?.toLowerCase()] || 'overview';
  };

  const handleSelectEntry = (entry) => {
    activateView(mapModuleToView(entry.module));
    setIsSidebarOpen(false);
  };

  const handleQuickScan = (e) => {
    e.preventDefault();
    const value = quickTarget.trim();
    if (!value) {
      activateView('network');
      return;
    }
    if (/^https?:\/\//i.test(value)) {
      activateView('scanner');
    } else if (/^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(value)) {
      activateView('network');
    } else {
      activateView('osint');
    }
  };

  if (!session) {
    return (
      <>
        <Auth
          onLogin={(newSession) => {
            setSessionExpiredMsg('');
            applySession(newSession);
          }}
          theme={theme}
          onThemeChange={setTheme}
          sessionExpiredMessage={sessionExpiredMsg}
        />
        <ResetPasswordModal
          isOpen={isResetPasswordOpen}
          onClose={() => setIsResetPasswordOpen(false)}
          onSuccess={() => setIsResetPasswordOpen(false)}
        />
        <BeginnerGuideModal
          isOpen={beginnerGuide.isOpen}
          isRequired={beginnerGuide.isRequired}
          onContinue={acknowledgeBeginnerGuide}
          onClose={acknowledgeBeginnerGuide}
        />
      </>
    );
  }

  const user = getUserDisplay(session.user);

  const normalizedFeed = historyData.map((item) => ({
    ...normalizeHistoryItem(item),
    module: mapModuleToView(item.module),
  }));

  const filteredFeed = globalSearch.trim()
    ? normalizedFeed.filter((row) =>
        `${row.target} ${row.action} ${row.severity} ${row.summary} ${row.moduleName}`
          .toLowerCase()
          .includes(globalSearch.toLowerCase())
      )
    : normalizedFeed;

  const recentFeed = filteredFeed.slice(0, 10);

  // Real metrics derived strictly from user history
  const totalScans = normalizedFeed.length;
  const flaggedCount = normalizedFeed.filter((r) => r.severity !== 'CLEAN').length;
  const criticalCount = normalizedFeed.filter((r) => r.severity === 'CRITICAL').length;
  const logScanCount = normalizedFeed.filter((r) => r.module === 'logs').length;
  const uniqueTargets = new Set(normalizedFeed.map((r) => r.target)).size;
  const last24hCount = historyFetchedAt
    ? normalizedFeed.filter((r) => {
    if (!r.createdAt) return false;
    return historyFetchedAt - new Date(r.createdAt).getTime() <= 24 * 60 * 60 * 1000;
  }).length
    : 0;

  // Latest log analysis entry, or latest entry overall if no logs yet
  const latestPayloadEntry =
    normalizedFeed.find((r) => r.module === 'logs') || normalizedFeed[0] || null;

  const handleCopyPayload = () => {
    if (!latestPayloadEntry) return;
    navigator.clipboard.writeText(JSON.stringify(latestPayloadEntry.rawPayload, null, 2));
    setCopiedPayload(true);
    setTimeout(() => setCopiedPayload(false), 1800);
  };

  const handleDownloadPayload = () => {
    if (!latestPayloadEntry) return;
    const blob = new Blob([JSON.stringify(latestPayloadEntry.rawPayload, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cypher-${latestPayloadEntry.module}-${latestPayloadEntry.id || 'entry'}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const renderSidebarContent = () => (
    <div className="flex flex-col h-full">
      {/* Brand Header */}
      <div className="h-16 px-4 flex items-center justify-between border-b border-slate-800/80 shrink-0">
        <button
          type="button"
          onClick={() => {
            activateView('overview');
            setIsMobileNavOpen(false);
          }}
          className="flex items-center gap-2.5 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 rounded-lg"
        >
          <div className="w-8 h-8 rounded-lg bg-blue-500/15 border border-blue-400/35 flex items-center justify-center">
            <Shield className="w-4 h-4 text-blue-300" aria-hidden="true" />
          </div>
          <span className="text-base font-bold tracking-wider text-white font-mono">CYPHER</span>
        </button>
        <span className="text-[11px] font-mono text-slate-400">v2.1.0</span>
      </div>

      {/* Primary Navigation */}
      <nav aria-label="Workbench navigation" className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = activeView === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                activateView(item.id);
                setIsMobileNavOpen(false);
              }}
              aria-current={isActive ? 'page' : undefined}
              className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 ${
                isActive
                  ? 'bg-slate-800/90 text-white border border-slate-700/80 shadow-sm'
                  : 'text-slate-400 hover:text-slate-100 hover:bg-slate-900/80 border border-transparent'
              }`}
            >
              <Icon
                className={`w-4 h-4 shrink-0 ${isActive ? 'text-blue-300' : 'text-slate-500'}`}
                aria-hidden="true"
              />
              <span className="truncate">{item.label}</span>
            </button>
          );
        })}

        <button
          type="button"
          onClick={() => {
            setIsSidebarOpen(true);
            setIsMobileNavOpen(false);
          }}
          className="w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium text-slate-400 hover:text-slate-100 hover:bg-slate-900/80 border border-transparent transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-400"
        >
          <History className="w-4 h-4 shrink-0 text-slate-500" aria-hidden="true" />
          <span className="truncate">Scan History</span>
          <span className="ml-auto text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-slate-300">
            {totalScans}
          </span>
        </button>
      </nav>

      {/* Bottom Controls */}
      <div className="p-3 border-t border-slate-800/80 space-y-1">
        <div className="px-3 py-1">
          <p className="mb-1.5 text-[11px] font-medium text-slate-400">Appearance</p>
          <ThemeSelector theme={theme} onThemeChange={setTheme} />
        </div>
        <button
          type="button"
          onClick={openBeginnerGuide}
          className="w-full flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-400 hover:text-slate-100 hover:bg-slate-900/80 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-400"
        >
          <HelpCircle className="w-4 h-4 text-slate-500" aria-hidden="true" />
          <span>Beginner Guide</span>
        </button>
        <button
          type="button"
          onClick={() => setIsResetPasswordOpen(true)}
          className="w-full flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-400 hover:text-slate-100 hover:bg-slate-900/80 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-400"
        >
          <Settings className="w-4 h-4 text-slate-500" aria-hidden="true" />
          <span>Settings</span>
        </button>
        <button
          type="button"
          onClick={handleLogout}
          className="w-full flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-rose-400 hover:text-rose-200 hover:bg-rose-950/30 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-rose-400"
        >
          <LogOut className="w-4 h-4" aria-hidden="true" />
          <span>Sign Out</span>
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen w-full bg-[#0f172a] text-slate-100 font-sans flex selection:bg-blue-500/30">
      {/* Desktop Left Sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-60 xl:w-64 bg-[#111827] border-r border-slate-800/80 shrink-0 sticky top-0 h-screen">
        {renderSidebarContent()}
      </aside>

      {/* Mobile Navigation Drawer */}
      <AnimatePresence>
        {isMobileNavOpen && (
          <div className="fixed inset-0 z-50 lg:hidden">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              onClick={() => setIsMobileNavOpen(false)}
              className="absolute inset-0 bg-black/70 backdrop-blur-sm"
            />
            <motion.aside
              initial={{ x: -260 }}
              animate={{ x: 0 }}
              exit={{ x: -260 }}
              transition={{ duration: 0.2 }}
              className="relative w-64 h-full bg-[#111827] border-r border-slate-800 shadow-2xl"
            >
              <button
                type="button"
                onClick={() => setIsMobileNavOpen(false)}
                aria-label="Close navigation menu"
                className="absolute top-4 right-3 p-1.5 text-slate-400 hover:text-white rounded-lg hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
              {renderSidebarContent()}
            </motion.aside>
          </div>
        )}
      </AnimatePresence>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0 bg-[#0d131f]">
        {/* Top Header Bar */}
        <header className="sticky top-0 z-30 h-16 px-4 sm:px-6 bg-[#111827]/90 backdrop-blur-xl border-b border-slate-800/80 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setIsMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 rounded-lg text-slate-300 hover:text-white hover:bg-slate-800"
            >
              <Menu className="w-5 h-5" />
            </button>

            <div className="flex items-center gap-2 text-sm truncate">
              <span className="text-slate-400 hidden sm:inline">Dashboard</span>
              <span className="text-slate-600 hidden sm:inline">/</span>
              <span className="font-semibold text-white truncate">
                {VIEW_LABELS[activeView]}
              </span>
            </div>

            <span className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-[11px] font-mono text-emerald-300 shrink-0">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" aria-hidden="true" />
              Live / Session Active
            </span>
          </div>

          <div className="flex items-center gap-2.5 sm:gap-3">
            {/* Global History Search */}
            <div className="relative hidden md:block w-56 xl:w-72">
              <label htmlFor="global-soc-search" className="sr-only">
                Search history by target IP, domain, or threat
              </label>
              <Search
                className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <input
                id="global-soc-search"
                type="text"
                value={globalSearch}
                onChange={(e) => setGlobalSearch(e.target.value)}
                placeholder="Search history by IP, domain..."
                className="w-full pl-9 pr-3 py-1.5 bg-slate-900/90 border border-slate-700/80 rounded-lg text-xs text-slate-100 placeholder-slate-400 focus:outline-none focus:border-blue-400 focus:ring-1 focus:ring-blue-500/40"
              />
            </div>

            <button
              type="button"
              onClick={() => fetchUserHistory()}
              disabled={historyLoading}
              aria-label="Sync user history"
              title="Refresh History"
              className="p-2 rounded-lg text-slate-300 hover:text-white hover:bg-slate-800 border border-transparent hover:border-slate-700 transition-colors disabled:opacity-50"
            >
              <RefreshCw
                className={`w-4 h-4 ${historyLoading ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
            </button>

            <button
              type="button"
              onClick={() => setIsSidebarOpen(true)}
              aria-label="Open activity history"
              className="p-2 rounded-lg text-slate-300 hover:text-white hover:bg-slate-800 border border-transparent hover:border-slate-700 transition-colors"
            >
              <Bell className="w-4 h-4" aria-hidden="true" />
            </button>

            <button
              type="button"
              onClick={openBeginnerGuide}
              className="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs text-slate-300 hover:text-white hover:bg-slate-800 border border-slate-700/80 transition-colors"
            >
              <HelpCircle className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Help &amp; Guide</span>
            </button>

            <div className="flex items-center gap-2 pl-2 border-l border-slate-800">
              <div className="w-7 h-7 rounded-full bg-blue-500/20 border border-blue-400/40 flex items-center justify-center text-[11px] font-bold text-blue-200 font-mono">
                {user.initials}
              </div>
              <span className="hidden sm:inline text-xs font-medium text-slate-200">
                ({user.name})
              </span>
            </div>
          </div>
        </header>

        {/* Scrollable Workspace Content */}
        <main className="flex-1 p-4 sm:p-6 space-y-5 max-w-[1440px] w-full mx-auto">
            {activeView === 'overview' && (
              <motion.div
                key="overview"
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -8 }}
                transition={{ duration: 0.2 }}
                className="space-y-5"
              >
                {/* Page Heading */}
                <div className="flex flex-wrap items-end justify-between gap-3">
                  <div>
                    <h1 className="text-2xl font-bold text-white tracking-tight">
                      Security Operations Workbench
                    </h1>
                    <p className="text-sm text-slate-400 mt-0.5">
                      Real-time metrics synced directly with your investigation history
                    </p>
                  </div>
                  {historyLoading && (
                    <span className="text-xs font-mono text-slate-400 inline-flex items-center gap-1.5">
                      <RefreshCw className="w-3 h-3 animate-spin" />
                      Syncing history...
                    </span>
                  )}
                </div>

                {/* 4 Live KPI(key performance indicator) Stat Cards */}
                <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
                  <div className="p-4 rounded-xl bg-[#161e2e] border border-slate-700/70">
                    <div className="flex items-center gap-2 text-xs text-slate-400 mb-2">
                      <Activity className="w-3.5 h-3.5 text-cyan-400" aria-hidden="true" />
                      <span>Total Recorded Scans</span>
                    </div>
                    <div className="text-2xl font-bold text-white font-mono">{totalScans}</div>
                    <div className="text-xs text-emerald-400 mt-0.5">
                      {last24hCount} in last 24h
                    </div>
                  </div>

                  <div className="p-4 rounded-xl bg-[#161e2e] border border-slate-700/70">
                    <div className="flex items-center gap-2 text-xs text-slate-400 mb-2">
                      <ShieldAlert className="w-3.5 h-3.5 text-rose-400" aria-hidden="true" />
                      <span>Flagged Threat Events</span>
                    </div>
                    <div className="text-2xl font-bold text-white font-mono">{flaggedCount}</div>
                    <div
                      className={`text-xs mt-0.5 ${
                        criticalCount > 0 ? 'text-rose-400' : 'text-slate-400'
                      }`}
                    >
                      Critical: {criticalCount}
                    </div>
                  </div>

                  <div className="p-4 rounded-xl bg-[#161e2e] border border-slate-700/70">
                    <div className="flex items-center gap-2 text-xs text-slate-400 mb-2">
                      <FileText className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                      <span>Log Analyses Run</span>
                    </div>
                    <div className="text-2xl font-bold text-white font-mono">{logScanCount}</div>
                    <div className="text-xs text-slate-400 mt-0.5">
                      {uniqueTargets} unique target{uniqueTargets === 1 ? '' : 's'}
                    </div>
                  </div>

                  <div className="p-4 rounded-xl bg-[#161e2e] border border-slate-700/70">
                    <div className="flex items-center gap-2 text-xs text-slate-400 mb-2">
                      <Lock className="w-3.5 h-3.5 text-blue-400" aria-hidden="true" />
                      <span>Session Status</span>
                    </div>
                    <div className="text-xl font-bold text-white font-mono">Authenticated</div>
                    <div className="text-xs text-emerald-400 mt-1">
                      Supabase history synced
                    </div>
                  </div>
                </div>

                {/* Quick Target Diagnostic & URL Scan Bar */}
                <form
                  onSubmit={handleQuickScan}
                  className="p-4 rounded-xl bg-[#161e2e] border border-slate-700/70 space-y-2.5"
                >
                  <label
                    htmlFor="quick-scan-input"
                    className="flex items-center gap-2 text-xs font-medium text-slate-200"
                  >
                    <Search className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                    Quick Target Launcher
                  </label>
                  <div className="flex flex-col sm:flex-row gap-2.5">
                    <input
                      id="quick-scan-input"
                      type="text"
                      value={quickTarget}
                      onChange={(e) => setQuickTarget(e.target.value)}
                      placeholder="Enter IPv4/CIDR (Network), URL (Scanner), or Domain/Email (OSINT)..."
                      className="flex-1 px-3.5 py-2.5 bg-slate-900/90 border border-slate-700 rounded-lg text-sm font-mono text-white placeholder-slate-400 focus:outline-none focus:border-blue-400 focus:ring-1 focus:ring-blue-500/40"
                    />
                    <button
                      type="submit"
                      className="px-4 py-2.5 bg-sky-600/85 hover:bg-sky-500 text-white text-sm font-medium rounded-lg inline-flex items-center justify-center gap-2 transition-colors shrink-0 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-300"
                    >
                      <Play className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Open Module</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => activateView('logs')}
                      className="px-4 py-2.5 bg-slate-800 hover:bg-slate-700 border border-slate-600/80 text-slate-200 text-sm font-medium rounded-lg inline-flex items-center justify-center gap-2 transition-colors shrink-0 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-400"
                    >
                      <FileText className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Parse Logs</span>
                    </button>
                  </div>
                </form>

                {/* Active Scan Results / Threat Feed */}
                <section
                  aria-labelledby="threat-feed-heading"
                  className="rounded-xl bg-[#161e2e] border border-slate-700/70 overflow-hidden"
                >
                  <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between gap-2">
                    <h2 id="threat-feed-heading" className="text-xs font-semibold text-slate-200">
                      Recent Scan Results / Threat Feed
                    </h2>
                    <button
                      type="button"
                      onClick={() => setIsSidebarOpen(true)}
                      className="text-[11px] font-mono text-sky-400 hover:text-sky-300 hover:underline"
                    >
                      View all ({totalScans})
                    </button>
                  </div>

                  {recentFeed.length > 0 ? (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <tbody className="divide-y divide-slate-800/80">
                          {recentFeed.map((row, idx) => (
                            <tr
                              key={row.id ?? `${row.target}-${idx}`}
                              onClick={() => activateView(row.module)}
                              className="hover:bg-slate-800/50 cursor-pointer transition-colors"
                            >
                              <td className="px-4 py-3 font-mono text-slate-100 whitespace-nowrap">
                                {row.target}
                              </td>
                              <td className="px-4 py-3 text-slate-300 whitespace-nowrap">
                                {row.action}
                              </td>
                              <td className="px-4 py-3 whitespace-nowrap">
                                <span
                                  data-severity={row.severity}
                                  className={`inline-block px-2.5 py-0.5 rounded-full border text-[10px] font-mono font-bold tracking-wider ${
                                    SEVERITY_BADGES[row.severity] || SEVERITY_BADGES.CLEAN
                                  }`}
                                >
                                  {row.severity}
                                </span>
                              </td>
                              <td className="px-4 py-3 text-slate-300">{row.summary}</td>
                              <td className="px-4 py-3 text-slate-500 font-mono whitespace-nowrap text-right">
                                {formatTimestamp(row.createdAt)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <div className="px-4 py-10 text-center text-slate-400">
                      <Inbox className="w-7 h-7 mx-auto text-slate-500 mb-2" aria-hidden="true" />
                      <p className="text-sm font-medium text-slate-300">
                        {globalSearch.trim()
                          ? `No history entries match "${globalSearch}".`
                          : 'No scans recorded yet.'}
                      </p>
                      {!globalSearch.trim() && (
                        <p className="text-xs text-slate-500 mt-1">
                          Run a scan in Network Diagnostics, URL Scanner, OSINT Recon, or SIEM Log Analyzer to populate this feed.
                        </p>
                      )}
                    </div>
                  )}
                </section>

                {/* Collapsible Live Payload Inspector (Reads Real Latest Entry) */}
                <section className="rounded-xl bg-[#161e2e] border border-slate-700/70 overflow-hidden">
                  <button
                    type="button"
                    onClick={() => setIsPayloadOpen((prev) => !prev)}
                    aria-expanded={isPayloadOpen}
                    className="w-full px-4 py-3 flex items-center justify-between text-xs font-semibold text-slate-200 hover:bg-slate-800/40 transition-colors"
                  >
                    <span className="flex items-center gap-2">
                      <FileText className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                      Latest Investigation Payload
                    </span>
                    {isPayloadOpen ? (
                      <ChevronUp className="w-4 h-4 text-slate-400" aria-hidden="true" />
                    ) : (
                      <ChevronDown className="w-4 h-4 text-slate-400" aria-hidden="true" />
                    )}
                  </button>

                  {isPayloadOpen && (
                    <div className="px-4 pb-4 space-y-3 border-t border-slate-800/80 pt-3">
                      {latestPayloadEntry ? (
                        <>
                          <div className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800 font-mono text-[11px] text-slate-300 overflow-x-auto whitespace-nowrap">
                            [{formatTimestamp(latestPayloadEntry.createdAt)}] [{latestPayloadEntry.severity}] {latestPayloadEntry.moduleName} — {latestPayloadEntry.target}: {latestPayloadEntry.summary}
                          </div>

                          <button
                            type="button"
                            onClick={() => setShowRawJson((prev) => !prev)}
                            className="text-[11px] font-mono text-slate-400 hover:text-slate-200 transition-colors"
                          >
                            {showRawJson ? '[-]' : '[+]'} {showRawJson ? 'Hide' : 'Expand'} Raw JSON Payload
                          </button>

                          {showRawJson && (
                            <div className="relative rounded-lg bg-slate-950/90 border border-slate-800 p-3 max-h-80 overflow-y-auto">
                              <div className="sticky top-0 float-right flex items-center gap-1.5 ml-2">
                                <button
                                  type="button"
                                  onClick={handleCopyPayload}
                                  aria-label="Copy JSON payload"
                                  className="p-1.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 hover:text-white"
                                >
                                  {copiedPayload ? (
                                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                                  ) : (
                                    <Copy className="w-3.5 h-3.5" />
                                  )}
                                </button>
                                <button
                                  type="button"
                                  onClick={handleDownloadPayload}
                                  aria-label="Download JSON payload"
                                  className="p-1.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 hover:text-white"
                                >
                                  <Download className="w-3.5 h-3.5" />
                                </button>
                              </div>
                              <pre className="text-[11px] font-mono text-slate-300 overflow-x-auto leading-relaxed">
                                {JSON.stringify(latestPayloadEntry.rawPayload, null, 2)}
                              </pre>
                            </div>
                          )}
                        </>
                      ) : (
                        <p className="text-xs font-mono text-slate-500 py-2">
                          No stored payload yet. Your most recent scan or log analysis result will appear here automatically.
                        </p>
                      )}
                    </div>
                  )}
                </section>
              </motion.div>
            )}

          {Object.entries(MODULE_COMPONENTS).map(([view, Module]) => (
            <div
              key={view}
              hidden={activeView !== view}
              aria-hidden={activeView !== view}
            >
              {(activeView === view || visitedViews.includes(view)) && (
                <Suspense
                  fallback={
                    <div className="p-6 text-sm text-slate-400" role="status">
                      Loading module...
                    </div>
                  }
                >
                  <Module />
                </Suspense>
              )}
            </div>
          ))}

          {/* Footer Status Strip */}
          <footer className="pt-2 pb-1 text-center text-[11px] font-mono text-slate-500">
            Supabase Auth Active • Vercel Frontend / Render Backend
          </footer>
        </main>
      </div>

      <ActivitySidebar
        isOpen={isSidebarOpen}
        onClose={() => setIsSidebarOpen(false)}
        history={historyData}
        onClear={handleClearHistory}
        onSelectEntry={handleSelectEntry}
        onFilterHistory={handleHistoryDateFilter}
        onLoadMore={handleLoadMoreHistory}
        hasMore={historyHasMore}
        isLoading={historyLoading}
        historyError={historyError}
      />

      <BeginnerGuideModal
        isOpen={beginnerGuide.isOpen}
        isRequired={beginnerGuide.isRequired}
        onContinue={acknowledgeBeginnerGuide}
        onClose={acknowledgeBeginnerGuide}
      />

      <ResetPasswordModal
        isOpen={isResetPasswordOpen}
        onClose={() => setIsResetPasswordOpen(false)}
        onSuccess={() => setIsResetPasswordOpen(false)}
      />
    </div>
  );
}
