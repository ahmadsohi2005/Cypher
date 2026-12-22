import { useState, useEffect, useMemo } from 'react';
import { History, X, Clock, Inbox, CalendarDays, Search, RotateCcw } from 'lucide-react';

const MODULE_COLORS = {
    'Network': 'bg-blue-500/15 text-blue-300 border-blue-400/35',
    'OSINT': 'bg-purple-500/15 text-purple-300 border-purple-400/35',
    'Log Analyzer': 'bg-emerald-500/15 text-emerald-300 border-emerald-400/35',
    'URL Scanner': 'bg-rose-500/15 text-rose-300 border-rose-400/35',
};

const FILTER_TABS = ['all', 'network', 'osint', 'log analyzer', 'url scanner'];

export default function ActivitySidebar({
    isOpen,
    onClose,
    history = [],
    onFilterHistory,
    onLoadMore,
    hasMore = false,
    isLoading = false,
    historyError = '',
}) {
    const [filter, setFilter] = useState('all');
    const [search, setSearch] = useState('');
    const [fromDate, setFromDate] = useState('');
    const [toDate, setToDate] = useState('');

    useEffect(() => {
        if (!isOpen) return;
        const handleKeyDown = (e) => {
            if (e.key === 'Escape' && onClose) {
                onClose();
            }
        };
        window.addEventListener('keydown', handleKeyDown);
        return () => window.removeEventListener('keydown', handleKeyDown);
    }, [isOpen, onClose]);

    const filteredHistory = useMemo(() => {
        const query = search.trim().toLowerCase();
        const safeHistory = Array.isArray(history) ? history : [];
        return safeHistory.filter((item) => {
            if (filter !== 'all' && item.module?.toLowerCase() !== filter) return false;
            if (query && !`${item.module || ''} ${item.action || ''} ${item.target || ''} ${item.summary || ''}`
                .toLowerCase()
                .includes(query)) return false;
            if (fromDate || toDate) {
                const date = new Date(item.created_at);
                if (Number.isNaN(date.getTime())) return false;
                const localDate = [
                    date.getFullYear(),
                    String(date.getMonth() + 1).padStart(2, '0'),
                    String(date.getDate()).padStart(2, '0'),
                ].join('-');
                if (fromDate && localDate < fromDate) return false;
                if (toDate && localDate > toDate) return false;
            }
            return true;
        });
    }, [history, filter, search, fromDate, toDate]);

    const updateDateRange = (nextFromDate, nextToDate) => {
        setFromDate(nextFromDate);
        setToDate(nextToDate);
        onFilterHistory?.({ fromDate: nextFromDate, toDate: nextToDate });
    };

    const formatTime = (isoString) => {
        if (!isoString) return '--:--';
        const date = new Date(isoString);
        if (Number.isNaN(date.getTime())) return '--:--';
        return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    };

    const formatDate = (isoString) => {
        if (!isoString) return 'Unknown date';
        const date = new Date(isoString);
        if (Number.isNaN(date.getTime())) return 'Unknown date';
        return date.toLocaleDateString([], {
            year: 'numeric',
            month: 'short',
            day: 'numeric',
        });
    };

    return (
        <>
            {isOpen && (
                <div
                    aria-hidden="true"
                    onClick={onClose}
                    className="fixed inset-0 bg-black/65 backdrop-blur-sm z-40 transition-opacity"
                />
            )}

            <aside
                aria-label="Investigation history"
                aria-hidden={!isOpen}
                className={`fixed top-0 left-0 h-full w-80 sm:w-96 bg-slate-950/92 backdrop-blur-2xl border-r border-slate-800/90 shadow-[0_0_50px_rgba(0,0,0,0.65)] z-50 transform transition-transform duration-300 ease-in-out flex flex-col ${
                    isOpen ? 'translate-x-0' : '-translate-x-full'
                }`}
            >
                {/* Header */}
                <div className="p-4 sm:p-5 border-b border-slate-800/80 flex items-center justify-between gap-3">
                    <div className="flex items-center gap-3 min-w-0">
                        <div className="w-9 h-9 rounded-xl bg-blue-500/15 border border-blue-400/35 flex items-center justify-center shrink-0">
                            <History className="w-4 h-4 text-blue-300" aria-hidden="true" />
                        </div>
                        <div className="min-w-0">
                            <div className="flex items-center gap-2">
                                <h2 className="text-base font-bold text-white truncate">
                                    Investigation History
                                </h2>
                                <span className="px-2 py-0.5 text-[11px] font-mono rounded-full bg-slate-900 border border-slate-700 text-slate-300">
                                    {filteredHistory.length}
                                </span>
                            </div>
                            <p className="text-xs text-slate-400 truncate">
                                Recent scans and diagnostic events
                            </p>
                        </div>
                    </div>
                    <button
                        type="button"
                        onClick={onClose}
                        aria-label="Close investigation history"
                        className="p-1.5 text-slate-400 hover:text-white rounded-lg hover:bg-slate-800 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 shrink-0"
                    >
                        <X className="w-4 h-4" aria-hidden="true" />
                    </button>
                </div>

                {/* Filter Tabs */}
                <div
                    role="tablist"
                    aria-label="Filter history by module"
                    className="flex gap-1.5 p-3 border-b border-slate-800/80 overflow-x-auto scrollbar-none text-xs"
                >
                    {FILTER_TABS.map((tab) => {
                        const isActive = filter === tab;
                        return (
                            <button
                                key={tab}
                                type="button"
                                role="tab"
                                aria-selected={isActive}
                                onClick={() => setFilter(tab)}
                                className={`px-3 py-1.5 rounded-lg capitalize whitespace-nowrap transition-all border focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 ${
                                    isActive
                                        ? 'bg-blue-600/25 text-blue-200 border-blue-400/50 font-semibold'
                                        : 'bg-slate-900/80 text-slate-300 border-slate-800 hover:bg-slate-800 hover:text-white'
                                }`}
                            >
                                {tab}
                            </button>
                        );
                    })}
                </div>

                <div className="p-3 border-b border-slate-800/80 space-y-2.5">
                    <label className="relative block">
                        <span className="sr-only">Search history</span>
                        <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
                        <input
                            type="search"
                            value={search}
                            onChange={(event) => setSearch(event.target.value)}
                            placeholder="Search target, action, summary..."
                            className="w-full pl-9 pr-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-xs text-slate-100 placeholder-slate-400 focus:outline-none focus:border-blue-400"
                        />
                    </label>
                    <div className="grid grid-cols-2 gap-2">
                        <label className="text-[11px] text-slate-400">
                            From
                            <span className="relative mt-1 block">
                                <CalendarDays className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true" />
                                <input
                                    type="date"
                                    value={fromDate}
                                    max={toDate || undefined}
                                    onChange={(event) => updateDateRange(event.target.value, toDate)}
                                    className="w-full pl-8 pr-2 py-1.5 bg-slate-900 border border-slate-700 rounded-lg text-xs text-slate-100 focus:outline-none focus:border-blue-400"
                                />
                            </span>
                        </label>
                        <label className="text-[11px] text-slate-400">
                            To
                            <span className="relative mt-1 block">
                                <CalendarDays className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true" />
                                <input
                                    type="date"
                                    value={toDate}
                                    min={fromDate || undefined}
                                    onChange={(event) => updateDateRange(fromDate, event.target.value)}
                                    className="w-full pl-8 pr-2 py-1.5 bg-slate-900 border border-slate-700 rounded-lg text-xs text-slate-100 focus:outline-none focus:border-blue-400"
                                />
                            </span>
                        </label>
                    </div>
                    {(fromDate || toDate || search) && (
                        <button
                            type="button"
                            onClick={() => {
                                setSearch('');
                                updateDateRange('', '');
                            }}
                            className="inline-flex items-center gap-1.5 text-[11px] text-slate-400 hover:text-white"
                        >
                            <RotateCcw className="w-3 h-3" aria-hidden="true" />
                            Clear date and search filters
                        </button>
                    )}
                </div>

                {/* Activity List */}
                <div className="flex-1 overflow-y-auto p-3 space-y-2.5 scrollbar-thin scrollbar-thumb-slate-800">
                    {historyError && (
                        <p role="alert" className="p-3 rounded-lg bg-rose-950/40 border border-rose-500/40 text-xs text-rose-200">
                            {historyError}
                        </p>
                    )}
                    {filteredHistory.length === 0 && isLoading ? (
                        <p role="status" className="py-8 text-center text-xs text-slate-400">
                            Loading history...
                        </p>
                    ) : filteredHistory.length === 0 ? (
                        <div className="flex flex-col items-center justify-center text-center py-20 px-4 text-slate-400">
                            <div className="w-11 h-11 rounded-2xl bg-slate-900 border border-slate-800 flex items-center justify-center mb-3">
                                <Inbox className="w-5 h-5 text-slate-500" aria-hidden="true" />
                            </div>
                            <p className="text-sm font-medium text-slate-300">No activity recorded</p>
                            <p className="text-xs text-slate-500 mt-1">
                                {filter === 'all'
                                    ? 'Run a scan in any module to populate your timeline.'
                                    : `No events logged for ${filter} yet.`}
                            </p>
                        </div>
                    ) : (
                        filteredHistory.map((item, idx) => (
                            <article
                                key={item.id ?? `${item.module}-${idx}`}
                                className="p-3.5 bg-slate-900/80 hover:bg-slate-900 border border-slate-800 hover:border-slate-700 rounded-xl transition-colors"
                            >
                                <div className="flex items-center justify-between gap-2 mb-2">
                                    <span
                                        className={`text-[10px] font-mono px-2 py-0.5 rounded-md border uppercase font-semibold ${
                                            MODULE_COLORS[item.module] ||
                                            'bg-slate-800 text-slate-200 border-slate-700'
                                        }`}
                                    >
                                        {item.module}
                                    </span>
                                    <span className="text-[11px] text-slate-400 font-mono inline-flex items-center gap-1 shrink-0">
                                        <Clock className="w-3 h-3 text-slate-500" aria-hidden="true" />
                                        {formatDate(item.created_at)} · {formatTime(item.created_at)}
                                    </span>
                                </div>
                                <div className="text-sm font-semibold text-slate-100 truncate">
                                    {item.action}:{' '}
                                    <span className="font-mono font-normal text-slate-300">
                                        {item.target}
                                    </span>
                                </div>
                                {item.summary && (
                                    <p className="text-xs text-slate-400 mt-1 line-clamp-2 leading-relaxed">
                                        {item.summary}
                                    </p>
                                )}
                            </article>
                        ))
                    )}
                    {hasMore && (
                        <button
                            type="button"
                            onClick={onLoadMore}
                            disabled={isLoading}
                            className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-slate-900 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-50"
                        >
                            {isLoading ? 'Loading...' : 'Load older history'}
                        </button>
                    )}
                </div>
            </aside>
        </>
    );
}
