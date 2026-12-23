import { useState, useRef, useEffect, useMemo } from 'react';
import apiClient, { API_ROOT } from '../utils/apiClient';
import { motion, AnimatePresence } from 'framer-motion';
import {
    FileText,
    Upload,
    Trash2,
    ShieldAlert,
    Activity,
    CheckCircle2,
    Copy,
    Check,
    Search,
    AlertCircle,
    Zap,
    Server,
    Flame,
    Monitor,
    RotateCcw,
} from 'lucide-react';
import LoadingSpinner from './LoadingSpinner';
import { saveActivity } from '../utils/historyManager';

const PRESETS = {
    web: `192.168.1.105 - - [19/Aug/2026:10:14:22 +0000] "GET /index.php?id=1' UNION SELECT null, username, password FROM users-- HTTP/1.1" 200 4522 "-" "Mozilla/5.0"
10.0.0.45 - - [19/Aug/2026:10:14:25 +0000] "GET /../../etc/passwd HTTP/1.1" 404 231 "-" "sqlmap/1.6.4"
192.168.1.105 - - [19/Aug/2026:10:15:01 +0000] "GET /search?q=<script>alert('XSS')</script> HTTP/1.1" 200 1200 "-" "Mozilla/5.0"
172.16.0.22 - - [19/Aug/2026:10:15:10 +0000] "GET /.env HTTP/1.1" 404 162 "-" "Nikto/2.1.6"
192.168.1.50 - - [19/Aug/2026:10:16:00 +0000] "GET /dashboard HTTP/1.1" 200 8921 "-" "Mozilla/5.0"`,

    auth: `Aug 19 11:02:10 secure-srv sshd[12450]: Failed password for root from 203.0.113.195 port 44210 ssh2
Aug 19 11:02:12 secure-srv sshd[12452]: Failed password for root from 203.0.113.195 port 44212 ssh2
Aug 19 11:02:15 secure-srv sshd[12455]: Failed password for invalid user admin from 203.0.113.195 port 44218 ssh2
Aug 19 11:02:18 secure-srv sshd[12458]: Failed password for invalid user test from 203.0.113.195 port 44222 ssh2
Aug 19 11:04:01 secure-srv sudo:   ahmad : TTY=pts/0 ; PWD=/home/ahmad ; USER=root ; COMMAND=/bin/cat /etc/shadow
Aug 19 11:05:00 secure-srv sshd[12500]: Accepted publickey for ahmad from 192.168.1.50 port 52140 ssh2`,

    windows: `2026-08-22 14:02:10 Event ID: 4625 Microsoft-Windows-Security-Auditing Audit Failure: An account failed to log on. Account Name: Administrator, Workstation Name: WIN-SRV01, Source Network Address: 192.168.1.180, Failure Reason: Unknown user name or bad password.
2026-08-22 14:02:12 Event ID: 4625 Microsoft-Windows-Security-Auditing Audit Failure: An account failed to log on. Account Name: Administrator, Workstation Name: WIN-SRV01, Source Network Address: 192.168.1.180, Failure Reason: Unknown user name or bad password.
2026-08-22 14:02:15 Event ID: 4625 Microsoft-Windows-Security-Auditing Audit Failure: An account failed to log on. Account Name: Administrator, Workstation Name: WIN-SRV01, Source Network Address: 192.168.1.180, Failure Reason: Unknown user name or bad password.
2026-08-22 14:05:00 Event ID: 4688 Microsoft-Windows-Security-Auditing A new process has been created. Creator Process Name: C:\\Windows\\System32\\cmd.exe, New Process Name: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA...
2026-08-22 14:06:22 Event ID: 7045 Service Control Manager A service was installed in the system. Service Name: RansomService, Service File Name: C:\\Users\\Public\\malware.exe, Service Type: user mode service
2026-08-22 14:07:01 Event ID: 1102 Microsoft-Windows-Eventlog The audit log was cleared by user: WIN-SRV01\\Attacker
2026-08-22 14:10:00 Application Error Event ID: 1000 Faulting application name: svchost.exe, version: 10.0.19041.1, time stamp: 0x5ee76cf7, Faulting module name: ntdll.dll, Exception code: 0xc0000005`,

    firewall: `Aug 19 12:00:01 edge-fw kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:1a:2b:3c:4d:5e SRC=198.51.100.4 DST=192.168.1.10 PROTO=TCP DPT=22
Aug 19 12:00:02 edge-fw kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:1a:2b:3c:4d:5e SRC=198.51.100.4 DST=192.168.1.10 PROTO=TCP DPT=80
Aug 19 12:00:03 edge-fw kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:1a:2b:3c:4d:5e SRC=198.51.100.4 DST=192.168.1.10 PROTO=TCP DPT=443
Aug 19 12:00:04 edge-fw kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:1a:2b:3c:4d:5e SRC=198.51.100.4 DST=192.168.1.10 PROTO=TCP DPT=3389`,
};

const countLines = (value) =>
    value ? value.replace(/(?:\r\n|\r|\n)$/, '').split(/\r\n|\r|\n/).length : 0;

// Convert arbitrary file bytes to base64 in chunks (spreading a whole 25 MB file into
// String.fromCharCode would exceed the JS argument limit).
const toBase64 = async (blob) => {
    const bytes = new Uint8Array(await blob.arrayBuffer());
    const chunkSize = 0x8000;
    let binary = '';
    for (let offset = 0; offset < bytes.length; offset += chunkSize) {
        binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
    }
    return btoa(binary);
};

// Render's free tier can drop the first connection while waking up. Retry transport-level
// failures once (never HTTP responses) with the same idempotent payload.
// Base64 JSON avoids WAF false positives on attack signatures inside the uploaded log text.
const postLogAnalysis = async (upload) => {
    const payload = {
        filename: upload.name,
        content_base64: await toBase64(upload),
    };
    for (let attempt = 0; attempt < 2; attempt += 1) {
        try {
            return await apiClient.post('/api/logs/analyze-base64', payload, {
                timeout: 120000,
            });
        } catch (requestError) {
            const transient = !requestError.response && requestError.code !== 'ECONNABORTED';
            if (attempt === 0 && transient) {
                await new Promise((resolve) => setTimeout(resolve, 1500));
                continue;
            }
            throw requestError;
        }
    }
};

export default function LogAnalyzer() {
    const [hasRawLogs, setHasRawLogs] = useState(false);
    const [hasSelectedFile, setHasSelectedFile] = useState(false);
    const [uploadedFileMeta, setUploadedFileMeta] = useState(null);
    const [loading, setLoading] = useState(false);
    const [results, setResults] = useState(null);
    const [error, setError] = useState('');
    const [copiedKey, setCopiedKey] = useState(null);
    const [searchFilter, setSearchFilter] = useState('');
    const [groupRepeated, setGroupRepeated] = useState(true);
    const [baselineMinimum, setBaselineMinimum] = useState(1);
    const [correlationThreshold, setCorrelationThreshold] = useState(3);
    const [lineCount, setLineCount] = useState(0);
    const fileInputRef = useRef(null);
    const textAreaRef = useRef(null);
    const selectedFileRef = useRef(null);
    const lineCountTimerRef = useRef(null);

    useEffect(() => {
        return () => clearTimeout(lineCountTimerRef.current);
    }, []);

    const handleRawLogsChange = (value) => {
        selectedFileRef.current = null;
        setHasSelectedFile(false);
        setUploadedFileMeta(null);
        setHasRawLogs(Boolean(value.trim()));
        setResults(null);
        setError('');
        setSearchFilter('');
        clearTimeout(lineCountTimerRef.current);
        lineCountTimerRef.current = setTimeout(() => {
            setLineCount(countLines(value));
        }, 250);
    };

    const copyToClipboard = async (text, key) => {
        if (!text) return;
        const formatted = typeof text === 'object' ? JSON.stringify(text, null, 2) : String(text);
        try {
            await navigator.clipboard.writeText(formatted);
            setCopiedKey(key);
            setTimeout(() => setCopiedKey(null), 2000);
        } catch (clipboardError) {
            setError(`Could not copy to clipboard: ${clipboardError.message}`);
        }
    };

    const handleAnalyze = async (e) => {
        if (e) e.preventDefault();
        const pastedLogs = textAreaRef.current?.value || '';
        if ((!selectedFileRef.current && !pastedLogs.trim()) || loading) return;

        setLoading(true);
        setError('');
        setResults(null);

        try {
            const upload = selectedFileRef.current || new File(
                [pastedLogs],
                'pasted-logs.txt',
                { type: 'text/plain' }
            );
            const res = await postLogAnalysis(upload);
            setResults(res.data);
            setUploadedFileMeta((current) =>
                current ? { ...current, lines: res.data.summary.total_lines } : current
            );
            saveActivity({
                module: 'Log Analyzer',
                action: 'Log Analysis',
                target: uploadedFileMeta
                    ? `${uploadedFileMeta.name} (${res.data.summary.total_lines} lines)`
                    : `Stream (${res.data.summary.total_lines} lines)`,
                summary: `Analyzed logs: found ${res.data.summary.total_threats} threat(s) and ${
                    res.data.summary.brute_force_alerts?.length || 0
                } brute-force attempt(s)`,
                fullResult: res.data,
            });
        } catch (err) {
            const detail = err.response?.data?.detail;
            if (typeof detail === 'string') {
                setError(detail);
            } else if (Array.isArray(detail) && detail.length) {
                setError(detail.map((item) => item.msg || JSON.stringify(item)).join('; '));
            } else if (!API_ROOT && !import.meta.env.DEV) {
                setError(
                    'Backend API URL is not configured for this deployment. Set VITE_API_BASE_URL or VITE_API_URL, then rebuild and redeploy the frontend.'
                );
            } else if (err.response.status === 403) {
                setError(
                    'The deployment firewall blocked this request (HTTP 403). Try a different log file or check the backend WAF rules.'
                );
            } else if (err.response) {
                setError(`Log analysis request failed with HTTP ${err.response.status}. Check the backend logs.`);
            } else if (err.code === 'ECONNABORTED') {
                setError('Log analysis timed out. Check that the backend is running and try again.');
            } else {
                const code = err.code ? ` (${err.code})` : '';
                setError(
                    `Could not reach the analysis API at ${API_ROOT || 'this deployment'}${code}. ` +
                    'The backend may be waking up from sleep or blocking the request; please retry in a moment.'
                );
            }
        } finally {
            setLoading(false);
        }
    };

    const handleFileUpload = (e) => {
        const file = e.target.files?.[0];
        // Reset the input so selecting the same file again still triggers onChange.
        e.target.value = '';
        if (!file) return;
        selectedFileRef.current = file;
        setHasSelectedFile(true);
        if (textAreaRef.current) textAreaRef.current.value = '';
        setHasRawLogs(false);
        setLineCount(0);
        clearTimeout(lineCountTimerRef.current);
        setError('');
        setResults(null);
        setUploadedFileMeta({
            name: file.name,
            size: `${(file.size / 1024).toFixed(1)} KB`,
            lines: null,
        });
    };

    const handleClear = () => {
        selectedFileRef.current = null;
        setHasSelectedFile(false);
        if (textAreaRef.current) textAreaRef.current.value = '';
        setHasRawLogs(false);
        setLineCount(0);
        clearTimeout(lineCountTimerRef.current);
        setUploadedFileMeta(null);
        setResults(null);
        setError('');
        setSearchFilter('');
        if (fileInputRef.current) fileInputRef.current.value = '';
    };

    const loadPreset = (presetKey) => {
        selectedFileRef.current = null;
        setHasSelectedFile(false);
        const preset = PRESETS[presetKey];
        if (textAreaRef.current) textAreaRef.current.value = preset;
        setHasRawLogs(true);
        setLineCount(countLines(preset));
        clearTimeout(lineCountTimerRef.current);
        setUploadedFileMeta(null);
        setError('');
        setResults(null);
        setSearchFilter('');
        setBaselineMinimum(1);
        if (fileInputRef.current) fileInputRef.current.value = '';
    };

    const filteredEvents = useMemo(() =>
        results?.flagged_events?.filter((event) => {
            if (!searchFilter.trim()) return true;
            const query = searchFilter.toLowerCase();
            return (
                event.threat?.toLowerCase().includes(query) ||
                event.raw?.toLowerCase().includes(query) ||
                event.severity?.toLowerCase().includes(query) ||
                event.category?.toLowerCase().includes(query) ||
                event.reason?.toLowerCase().includes(query) ||
                event.asset?.toLowerCase().includes(query) ||
                event.mitre?.id?.toLowerCase().includes(query) ||
                String(event.line).includes(query)
            );
        }) || [],
    [results, searchFilter]);

    const triageGroups = useMemo(() => {
        const groups = new Map();
        filteredEvents.forEach((event) => {
            const key = [
                event.threat,
                event.source_ip || '',
                event.destination_ip || '',
                event.asset || '',
            ].join('|');
            if (!groups.has(key)) groups.set(key, []);
            groups.get(key).push(event);
        });

        return Array.from(groups.values())
            .filter((events) => events.length >= baselineMinimum)
            .flatMap((events) =>
                groupRepeated
                    ? [{ ...events[0], occurrences: events.length, evidence: events.slice(0, 3) }]
                    : events.map((event) => ({ ...event, occurrences: 1, evidence: [event] }))
            );
    }, [filteredEvents, baselineMinimum, groupRepeated]);

    const correlatedAuthSources = useMemo(() => {
        const sources = new Map();
        (results?.flagged_events || []).filter((event) => event.failed_auth === 'true')
            .forEach((event) => {
                const source = event.source_ip || `User: ${event.user || 'Unknown'}`;
                if (!sources.has(source)) sources.set(source, []);
                sources.get(source).push(event);
            });
        return Array.from(sources.entries())
            .filter(([, events]) => events.length >= correlationThreshold)
            .map(([source, events]) => ({ source, events }));
    }, [results, correlationThreshold]);

    return (
        <section
            aria-labelledby="log-analyzer-heading"
            className="w-full bg-slate-900/70 backdrop-blur-2xl border border-slate-700/70 rounded-2xl shadow-[0_24px_80px_rgba(0,0,0,0.55)] p-5 sm:p-7 text-slate-100 relative overflow-hidden"
        >
            {/* Ambient Glow & Dot Grid */}
            <div
                aria-hidden="true"
                className="pointer-events-none absolute inset-0 bg-[radial-gradient(#1e293b_1px,transparent_1px)] [background-size:24px_24px] opacity-25"
            />
            <div
                aria-hidden="true"
                className="pointer-events-none absolute -top-24 -right-24 w-80 h-80 bg-emerald-500/12 rounded-full blur-[100px]"
            />
            <div
                aria-hidden="true"
                className="pointer-events-none absolute -bottom-24 -left-24 w-72 h-72 bg-teal-500/10 rounded-full blur-[100px]"
            />

            {/* Header */}
            <header className="relative z-10 flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-5 mb-6 border-b border-slate-800/80">
                <div className="flex items-center gap-3.5">
                    <div className="w-11 h-11 rounded-xl bg-gradient-to-br from-emerald-500/20 to-teal-400/20 border border-emerald-400/35 flex items-center justify-center shadow-[0_0_24px_rgba(16,185,129,0.2)] shrink-0">
                        <FileText className="w-5 h-5 text-emerald-300" aria-hidden="true" />
                    </div>
                    <div>
                        <h1
                            id="log-analyzer-heading"
                            className="text-xl sm:text-2xl font-bold text-white tracking-tight"
                        >
                            Log Analyzer & SIEM
                        </h1>
                        <p className="text-sm text-slate-300 mt-0.5">
                            Heuristic regex signature matching, brute-force correlation, and attack telemetry parsing.
                        </p>
                    </div>
                </div>

                <div className="flex items-center gap-2 self-start sm:self-auto bg-slate-950/80 px-3 py-1.5 rounded-full border border-slate-700/80 text-xs font-mono text-emerald-300">
                    <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" aria-hidden="true" />
                    <span>{loading ? 'TRIAGING LOGS' : 'MAX 25MB • READY'}</span>
                </div>
            </header>

            {/* Input & Presets Card */}
            <div className="relative z-10 bg-slate-950/70 border border-slate-800 rounded-2xl p-5 mb-6">
                <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
                    <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-mono text-slate-300 uppercase tracking-wider">
                            Samples:
                        </span>
                        <button
                            type="button"
                            onClick={() => loadPreset('web')}
                            disabled={loading}
                            className="px-3 py-1.5 bg-slate-900 hover:bg-slate-800 text-slate-200 hover:text-white text-xs font-mono rounded-lg border border-slate-700 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                        >
                            Web Attacks
                        </button>
                        <button
                            type="button"
                            onClick={() => loadPreset('auth')}
                            disabled={loading}
                            className="px-3 py-1.5 bg-slate-900 hover:bg-slate-800 text-slate-200 hover:text-white text-xs font-mono rounded-lg border border-slate-700 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                        >
                            SSH Brute Force
                        </button>
                        <button
                            type="button"
                            onClick={() => loadPreset('windows')}
                            disabled={loading}
                            className="px-3 py-1.5 bg-slate-900 hover:bg-slate-800 text-slate-200 hover:text-white text-xs font-mono rounded-lg border border-slate-700 transition-colors inline-flex items-center gap-1.5 focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                        >
                            <Monitor className="w-3.5 h-3.5 text-cyan-300" aria-hidden="true" />
                            <span>Windows Events</span>
                        </button>
                        <button
                            type="button"
                            onClick={() => loadPreset('firewall')}
                            disabled={loading}
                            className="px-3 py-1.5 bg-slate-900 hover:bg-slate-800 text-slate-200 hover:text-white text-xs font-mono rounded-lg border border-slate-700 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                        >
                            Firewall Drops
                        </button>
                    </div>

                    <div className="flex items-center gap-2">
                        <input
                            ref={fileInputRef}
                            id="log-file-upload"
                            type="file"
                            accept=".log,.txt,.csv,.xml,.evtx"
                            onChange={handleFileUpload}
                            disabled={loading}
                            className="sr-only"
                        />
                        <button
                            type="button"
                            onClick={() => fileInputRef.current?.click()}
                            disabled={loading}
                            className="px-3.5 py-1.5 bg-slate-900 hover:bg-slate-800 text-xs font-mono font-medium rounded-lg text-slate-200 border border-slate-700 hover:border-emerald-400/50 transition-all inline-flex items-center gap-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                        >
                            <Upload className="w-3.5 h-3.5 text-emerald-300" aria-hidden="true" />
                            <span>Upload File</span>
                        </button>
                        {(hasRawLogs || uploadedFileMeta || results) && (
                            <button
                                type="button"
                                onClick={handleClear}
                                disabled={loading}
                                className="px-3 py-1.5 bg-slate-900 hover:bg-rose-950/40 text-slate-300 hover:text-rose-200 text-xs font-mono rounded-lg border border-slate-700 hover:border-rose-500/40 transition-colors inline-flex items-center gap-1.5 focus:outline-none focus-visible:ring-2 focus-visible:ring-rose-400"
                            >
                                <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                                <span>Clear</span>
                            </button>
                        )}
                    </div>
                </div>

                {/* Uploaded File Meta Banner */}
                {uploadedFileMeta && (
                    <div
                        role="status"
                        className="mb-3 px-3.5 py-2 bg-emerald-950/35 border border-emerald-500/40 rounded-xl flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-emerald-200"
                    >
                        <div className="flex items-center gap-2">
                            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" aria-hidden="true" />
                            <span>
                                Loaded: <strong>{uploadedFileMeta.name}</strong> ({uploadedFileMeta.size}
                                {uploadedFileMeta.lines != null
                                    ? ` • ${uploadedFileMeta.lines.toLocaleString()} lines`
                                    : ''})
                            </span>
                        </div>
                        <span className="text-[11px] bg-emerald-500/20 px-2 py-0.5 rounded font-bold">
                            READY
                        </span>
                    </div>
                )}

                <form onSubmit={handleAnalyze} className="space-y-3.5">
                    <div>
                        <div className="flex items-center justify-between mb-1.5">
                            <label htmlFor="raw-logs-input" className="text-xs font-medium text-slate-200">
                                Raw log stream
                            </label>
                            <span className="text-xs font-mono text-slate-400">
                                {lineCount.toLocaleString()} line{lineCount === 1 ? '' : 's'}
                            </span>
                        </div>
                        <textarea
                            id="raw-logs-input"
                            ref={textAreaRef}
                            onChange={(e) => handleRawLogsChange(e.target.value)}
                            placeholder="Paste raw log lines (Windows Events / Nginx / Apache / SSH / Syslog / UFW) or upload a .log file..."
                            rows={7}
                            aria-describedby="log-input-hint"
                            disabled={loading}
                            className="w-full p-4 bg-slate-900/90 border border-slate-700 rounded-xl font-mono text-xs sm:text-sm text-slate-100 placeholder-slate-400 focus:border-emerald-400 focus:ring-2 focus:ring-emerald-500/30 focus:outline-none scrollbar-thin scrollbar-thumb-slate-700 transition-all leading-relaxed disabled:opacity-50"
                        />
                        <p id="log-input-hint" className="mt-1 text-xs text-slate-400">
                            Samples only fill the editor; click Execute SIEM Analysis to run them. You can also paste your own
                            log lines. Supports UTF-8/UTF-16 text, Event Viewer XML, and binary .evtx exports (up to 25 MB).
                        </p>
                    </div>

                    <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5">
                        <button
                            type="submit"
                            disabled={loading || (!hasSelectedFile && !hasRawLogs)}
                            className="flex-1 py-3 bg-gradient-to-r from-emerald-600 to-teal-500 hover:from-emerald-500 hover:to-teal-400 text-white font-semibold rounded-xl shadow-[0_8px_24px_rgba(16,185,129,0.28)] disabled:opacity-50 disabled:cursor-not-allowed disabled:shadow-none focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-300 transition-all flex items-center justify-center gap-2 text-sm"
                        >
                            <Zap className="w-4 h-4" aria-hidden="true" />
                            <span>
                                {loading ? 'Correlating security events...' : 'Execute SIEM Analysis'}
                            </span>
                        </button>
                    </div>
                </form>
            </div>

            {/* Live Status Region */}
            <div aria-live="polite" aria-atomic="true" className="relative z-10">
                <AnimatePresence>
                    {error && (
                        <motion.div
                            key="error"
                            role="alert"
                            initial={{ opacity: 0, y: -8 }}
                            animate={{ opacity: 1, y: 0 }}
                            exit={{ opacity: 0 }}
                            className="p-4 bg-rose-950/45 border border-rose-500/45 text-rose-200 rounded-xl text-sm mb-5 flex items-start gap-3"
                        >
                            <AlertCircle className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" aria-hidden="true" />
                            <div>
                                <span className="font-semibold text-rose-100 block font-mono text-xs uppercase mb-0.5">
                                    Analyzer error
                                </span>
                                <span>{error}</span>
                            </div>
                        </motion.div>
                    )}

                    {loading && (
                        <motion.div
                            key="loading"
                            role="status"
                            initial={{ opacity: 0 }}
                            animate={{ opacity: 1 }}
                            exit={{ opacity: 0 }}
                            className="my-6"
                        >
                            <LoadingSpinner
                                text="Scanning regex signatures, brute-force thresholds & IP sources..."
                                color="#34d399"
                            />
                        </motion.div>
                    )}

                    {results && (
                        <motion.div
                            key="results"
                            initial={{ opacity: 0, y: 12 }}
                            animate={{ opacity: 1, y: 0 }}
                            transition={{ duration: 0.22 }}
                            className="space-y-5"
                        >
                            {/* Global Result Bar */}
                            <div className="flex items-center justify-between px-1">
                                <span className="text-xs font-mono text-emerald-300 inline-flex items-center gap-1.5">
                                    <span className="w-2 h-2 rounded-full bg-emerald-400" aria-hidden="true" />
                                    Analysis complete
                                </span>
                                <button
                                    type="button"
                                    onClick={() => copyToClipboard(results, 'raw-json')}
                                    className="inline-flex items-center gap-1.5 text-xs font-mono text-slate-300 hover:text-white bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded-lg px-2.5 py-1 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                                >
                                    {copiedKey === 'raw-json' ? (
                                        <>
                                            <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                                            <span>Copied JSON</span>
                                        </>
                                    ) : (
                                        <>
                                            <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                                            <span>Copy JSON</span>
                                        </>
                                    )}
                                </button>
                            </div>

                            {/* Metric Counters */}
                            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
                                <div className="p-5 bg-slate-950/80 border border-slate-800 rounded-2xl">
                                    <span className="text-xs uppercase font-mono text-slate-400 block mb-1">
                                        Ingested Lines
                                    </span>
                                    <span className="text-3xl font-bold text-white font-mono">
                                        {results.summary.total_lines?.toLocaleString()}
                                    </span>
                                </div>
                                <div
                                    className={`p-5 border rounded-2xl ${
                                        results.summary.total_threats > 0
                                            ? 'bg-rose-950/35 border-rose-500/45'
                                            : 'bg-slate-950/80 border-slate-800'
                                    }`}
                                >
                                    <span className="text-xs uppercase font-mono text-slate-400 block mb-1">
                                        Flagged Threats
                                    </span>
                                    <span
                                        className={`text-3xl font-bold font-mono ${
                                            results.summary.total_threats > 0
                                                ? 'text-rose-300'
                                                : 'text-emerald-300'
                                        }`}
                                    >
                                        {results.summary.total_threats}
                                    </span>
                                </div>
                                <div
                                    className={`p-5 border rounded-2xl ${
                                        results.summary.brute_force_alerts?.length > 0
                                            ? 'bg-amber-950/35 border-amber-500/45'
                                            : 'bg-slate-950/80 border-slate-800'
                                    }`}
                                >
                                    <span className="text-xs uppercase font-mono text-slate-400 block mb-1">
                                        Brute-Force Alerts
                                    </span>
                                    <span
                                        className={`text-3xl font-bold font-mono ${
                                            results.summary.brute_force_alerts?.length > 0
                                                ? 'text-amber-300'
                                                : 'text-slate-300'
                                        }`}
                                    >
                                        {results.summary.brute_force_alerts?.length || 0}
                                    </span>
                                </div>
                            </div>

                            {/* HTTP Status Distribution */}
                            {Object.keys(results.summary.http_status_codes || {}).length > 0 && (
                                <div className="p-4 bg-slate-950/80 border border-slate-800 rounded-2xl">
                                    <div className="flex flex-wrap items-center gap-3">
                                        <span className="text-xs font-mono uppercase tracking-wider text-slate-400">
                                            HTTP Status Codes
                                        </span>
                                        {Object.entries(results.summary.http_status_codes).map(([code, count]) => (
                                            <span
                                                key={code}
                                                className={`px-2.5 py-1 rounded-lg border font-mono text-xs font-bold ${
                                                    code.startsWith('2')
                                                        ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
                                                        : code.startsWith('3')
                                                          ? 'bg-sky-500/10 text-sky-300 border-sky-500/30'
                                                          : code.startsWith('4')
                                                            ? 'bg-amber-500/10 text-amber-300 border-amber-500/30'
                                                            : 'bg-rose-500/10 text-rose-300 border-rose-500/30'
                                                }`}
                                            >
                                                {code} · {count}
                                            </span>
                                        ))}
                                    </div>
                                </div>
                            )}

                            {/* Brute-Force Banner */}
                            {results.summary.brute_force_alerts?.length > 0 && (
                                <div className="p-5 bg-amber-950/30 border border-amber-500/45 rounded-2xl">
                                    <div className="flex items-center gap-2 mb-3">
                                        <Flame className="w-5 h-5 text-amber-300" aria-hidden="true" />
                                        <h2 className="text-sm font-bold text-amber-300 uppercase tracking-wider font-mono">
                                            Authentication Anomaly Alert
                                        </h2>
                                    </div>
                                    <div className="space-y-2">
                                        {results.summary.brute_force_alerts.map((alert, idx) => (
                                            <div
                                                key={idx}
                                                className="p-3 bg-slate-900/90 rounded-xl border border-amber-500/25 text-xs font-mono text-amber-100 flex items-center justify-between gap-2"
                                            >
                                                <span>
                                                    Host <strong className="text-white underline">{alert.ip}</strong>{' '}
                                                    generated {alert.failed_attempts} failed attempts (
                                                    {alert.assessment}).
                                                </span>
                                                <button
                                                    type="button"
                                                    onClick={() => copyToClipboard(alert.ip, `bf-ip-${idx}`)}
                                                    aria-label={`Copy ${alert.ip}`}
                                                    className="text-slate-300 hover:text-white shrink-0"
                                                >
                                                    {copiedKey === `bf-ip-${idx}` ? (
                                                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                                                    ) : (
                                                        <Copy className="w-3.5 h-3.5" />
                                                    )}
                                                </button>
                                            </div>
                                        ))}
                                    </div>
                                </div>
                            )}

                            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                                <section className="p-5 bg-slate-950/80 border border-slate-800 rounded-2xl">
                                    <h2 className="text-sm font-bold text-white mb-3">Noise reduction &amp; baseline controls</h2>
                                    <div className="flex flex-wrap items-center gap-x-5 gap-y-3">
                                        <label className="inline-flex items-center gap-2 text-xs text-slate-300">
                                            <input
                                                type="checkbox"
                                                checked={groupRepeated}
                                                onChange={(event) => setGroupRepeated(event.target.checked)}
                                                className="accent-emerald-400"
                                            />
                                            Group repeated detections by signature and asset
                                        </label>
                                        <label className="inline-flex items-center gap-2 text-xs text-slate-300">
                                            Minimum matches
                                            <input
                                                type="number"
                                                min="1"
                                                max="100"
                                                value={baselineMinimum}
                                                onChange={(event) =>
                                                    setBaselineMinimum(Math.min(100, Math.max(1, Number(event.target.value) || 1)))
                                                }
                                                className="w-16 rounded border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-white"
                                            />
                                        </label>
                                    </div>
                                    <p className="mt-3 text-[11px] leading-relaxed text-slate-500">
                                        The threshold applies to this upload only; it is a tuning control, not a learned historical baseline.
                                        Grouped cards retain up to three raw evidence lines.
                                    </p>
                                </section>

                                <section className="p-5 bg-slate-950/80 border border-slate-800 rounded-2xl">
                                    <div className="flex flex-wrap items-center justify-between gap-3">
                                        <div>
                                            <h2 className="text-sm font-bold text-white">Multi-event correlation rule</h2>
                                            <p className="mt-1 text-[11px] text-slate-400">
                                                Correlate failed logins sharing a source within this uploaded dataset.
                                            </p>
                                        </div>
                                        <label className="inline-flex items-center gap-2 text-xs text-slate-300">
                                            Threshold
                                            <input
                                                type="number"
                                                min="2"
                                                max="100"
                                                value={correlationThreshold}
                                                onChange={(event) =>
                                                    setCorrelationThreshold(Math.min(100, Math.max(2, Number(event.target.value) || 2)))
                                                }
                                                className="w-16 rounded border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-white"
                                            />
                                        </label>
                                    </div>
                                    <div className="mt-3 space-y-2">
                                        {correlatedAuthSources.length ? (
                                            correlatedAuthSources.map(({ source, events }) => (
                                                <div key={source} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/25 bg-amber-950/20 px-3 py-2 text-xs">
                                                    <span className="font-mono text-amber-100">{source}</span>
                                                    <span className="font-mono text-amber-300">
                                                        {events.length} failed events · lines {events.map((event) => event.line).join(', ')}
                                                    </span>
                                                </div>
                                            ))
                                        ) : (
                                            <p className="text-xs text-slate-500">No source meets the current correlation threshold.</p>
                                        )}
                                    </div>
                                </section>
                            </div>

                            {/* Top IPs & Signatures */}
                            <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
                                <div className="p-5 bg-slate-950/80 border border-slate-800 rounded-2xl">
                                    <div className="flex items-center justify-between mb-3.5">
                                        <h2 className="text-base font-bold text-white flex items-center gap-2">
                                            <Server className="w-4 h-4 text-emerald-300" aria-hidden="true" />
                                            Top Offending Source IPs
                                        </h2>
                                        <span className="text-xs font-mono text-slate-400">
                                            {results.summary.top_source_ips.length} IPs
                                        </span>
                                    </div>
                                    <div className="space-y-2 max-h-52 overflow-y-auto pr-1 scrollbar-thin scrollbar-thumb-slate-700">
                                        {results.summary.top_source_ips.length > 0 ? (
                                            results.summary.top_source_ips.map((item, idx) => (
                                                <div
                                                    key={idx}
                                                    className="flex justify-between items-center p-3 bg-slate-900/90 rounded-xl border border-slate-800 font-mono text-xs"
                                                >
                                                    <div className="flex items-center gap-2">
                                                        <span
                                                            className="w-2 h-2 rounded-full bg-rose-400"
                                                            aria-hidden="true"
                                                        />
                                                        <span className="text-white font-semibold">{item.ip}</span>
                                                    </div>
                                                    <div className="flex items-center gap-2">
                                                        <span className="px-2 py-0.5 bg-rose-500/10 text-rose-200 border border-rose-500/30 rounded text-[11px] font-bold">
                                                            {item.count} events
                                                        </span>
                                                        <button
                                                            type="button"
                                                            onClick={() => copyToClipboard(item.ip, `ip-${idx}`)}
                                                            aria-label={`Copy ${item.ip}`}
                                                            className="text-slate-400 hover:text-white"
                                                        >
                                                            {copiedKey === `ip-${idx}` ? (
                                                                <Check className="w-3.5 h-3.5 text-emerald-400" />
                                                            ) : (
                                                                <Copy className="w-3.5 h-3.5" />
                                                            )}
                                                        </button>
                                                    </div>
                                                </div>
                                            ))
                                        ) : (
                                            <span className="text-xs text-slate-400 font-mono italic">
                                                No distinct source IPs identified.
                                            </span>
                                        )}
                                    </div>
                                </div>

                                <div className="p-5 bg-slate-950/80 border border-slate-800 rounded-2xl">
                                    <div className="flex items-center justify-between mb-3.5">
                                        <h2 className="text-base font-bold text-white flex items-center gap-2">
                                            <Server className="w-4 h-4 text-sky-300" aria-hidden="true" />
                                            Top Destination IPs
                                        </h2>
                                        <span className="text-xs font-mono text-slate-400">
                                            {results.summary.top_destination_ips?.length || 0} IPs
                                        </span>
                                    </div>
                                    <div className="space-y-2 max-h-52 overflow-y-auto pr-1 scrollbar-thin scrollbar-thumb-slate-700">
                                        {results.summary.top_destination_ips?.length > 0 ? (
                                            results.summary.top_destination_ips.map((item) => (
                                                <div
                                                    key={item.ip}
                                                    className="flex justify-between items-center p-3 bg-slate-900/90 rounded-xl border border-slate-800 font-mono text-xs"
                                                >
                                                    <span className="text-white font-semibold">{item.ip}</span>
                                                    <span className="px-2 py-0.5 bg-sky-500/10 text-sky-200 border border-sky-500/30 rounded text-[11px] font-bold">
                                                        {item.count} events
                                                    </span>
                                                </div>
                                            ))
                                        ) : (
                                            <span className="text-xs text-slate-400 font-mono italic">
                                                No distinct destination IPs identified.
                                            </span>
                                        )}
                                    </div>
                                </div>

                                <div className="p-5 bg-slate-950/80 border border-slate-800 rounded-2xl">
                                    <div className="flex items-center justify-between mb-3.5">
                                        <h2 className="text-base font-bold text-white flex items-center gap-2">
                                            <ShieldAlert className="w-4 h-4 text-emerald-300" aria-hidden="true" />
                                            Detected Attack Signatures
                                        </h2>
                                        <span className="text-xs font-mono text-slate-400">
                                            {Object.keys(results.summary.threat_distribution).length} signatures
                                        </span>
                                    </div>
                                    <div className="space-y-2 max-h-52 overflow-y-auto pr-1 scrollbar-thin scrollbar-thumb-slate-700">
                                        {Object.entries(results.summary.threat_distribution).length > 0 ? (
                                            Object.entries(results.summary.threat_distribution).map(
                                                ([threat, count], idx) => (
                                                    <div
                                                        key={idx}
                                                        className="flex justify-between items-center p-3 bg-slate-900/90 rounded-xl border border-slate-800 text-xs gap-2"
                                                    >
                                                        <span className="text-rose-200 font-mono font-medium">
                                                            {threat}
                                                        </span>
                                                        <span className="font-mono text-rose-300 font-bold bg-rose-500/10 border border-rose-500/30 px-2 py-0.5 rounded shrink-0">
                                                            {count} matches
                                                        </span>
                                                    </div>
                                                )
                                            )
                                        ) : (
                                            <span className="text-xs text-slate-400 font-mono italic">
                                                No known attack signatures triggered.
                                            </span>
                                        )}
                                    </div>
                                </div>
                            </div>

                            {/* Explainable Triage Cards */}
                            <div className="p-5 bg-slate-950/80 border border-slate-800 rounded-2xl">
                                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
                                    <h2 className="text-base font-bold text-white flex items-center gap-2">
                                        <Activity className="w-5 h-5 text-emerald-300" aria-hidden="true" />
                                        Explainable Triage Cards
                                    </h2>
                                    <div className="flex items-center gap-2 w-full sm:w-auto">
                                        <div className="relative flex-1 sm:w-64">
                                            <label htmlFor="event-filter" className="sr-only">
                                                Filter triaged events
                                            </label>
                                            <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                                                <Search className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                                            </div>
                                            <input
                                                id="event-filter"
                                                type="text"
                                                value={searchFilter}
                                                onChange={(e) => setSearchFilter(e.target.value)}
                                                placeholder="Filter by threat, asset, MITRE ID..."
                                                className="w-full pl-9 pr-3 py-1.5 bg-slate-900 border border-slate-700 rounded-lg text-xs font-mono text-white placeholder-slate-400 focus:outline-none focus:border-emerald-400 focus:ring-2 focus:ring-emerald-500/30"
                                            />
                                        </div>
                                        {searchFilter && (
                                            <button
                                                type="button"
                                                onClick={() => setSearchFilter('')}
                                                aria-label="Reset filter"
                                                className="p-1.5 text-slate-300 hover:text-white bg-slate-900 border border-slate-700 rounded-lg"
                                            >
                                                <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                                            </button>
                                        )}
                                    </div>
                                </div>

                                <div className="space-y-2.5 max-h-96 overflow-y-auto pr-1 scrollbar-thin scrollbar-thumb-slate-700">
                                    {triageGroups.length > 0 ? (
                                        triageGroups.slice(0, 200).map((event, idx) => (
                                            <div
                                                key={`${event.threat}-${event.line}-${event.asset || idx}`}
                                                className="p-3.5 bg-slate-900/90 border border-slate-800 rounded-xl flex flex-col gap-2 text-xs hover:border-slate-600 transition-colors"
                                            >
                                                <div className="flex flex-wrap justify-between items-center gap-2">
                                                    <div className="flex items-center gap-2">
                                                        <span className="px-2 py-0.5 bg-slate-950 border border-slate-700 text-slate-300 font-mono font-bold rounded text-[11px]">
                                                            {event.occurrences > 1
                                                                ? `${event.occurrences} MATCHES`
                                                                : `LINE ${event.line}`}
                                                        </span>
                                                        <span className="font-bold text-rose-300 font-mono">
                                                            {event.threat}
                                                        </span>
                                                        {event.user && (
                                                            <span className="text-slate-300 font-mono">
                                                                User: {event.user}
                                                            </span>
                                                        )}
                                                        {event.asset && (
                                                            <span className="text-cyan-200 font-mono">
                                                                Asset: {event.asset}
                                                            </span>
                                                        )}
                                                    </div>
                                                    <div className="flex items-center gap-2">
                                                        <span
                                                            className={`px-2.5 py-0.5 rounded text-[11px] font-mono font-bold uppercase border ${
                                                                event.severity?.toLowerCase() === 'high' ||
                                                                event.severity?.toLowerCase() === 'critical'
                                                                    ? 'bg-rose-500/10 text-rose-200 border-rose-500/35'
                                                                    : event.severity?.toLowerCase() === 'medium'
                                                                      ? 'bg-amber-500/10 text-amber-200 border-amber-500/35'
                                                                      : 'bg-sky-500/10 text-sky-200 border-sky-500/35'
                                                            }`}
                                                        >
                                                            {event.severity}
                                                        </span>
                                                        <button
                                                            type="button"
                                                            onClick={() => copyToClipboard(event.raw, `evt-${idx}`)}
                                                            aria-label={`Copy line ${event.line}`}
                                                            className="text-slate-400 hover:text-white"
                                                        >
                                                            {copiedKey === `evt-${idx}` ? (
                                                                <Check className="w-3.5 h-3.5 text-emerald-400" />
                                                            ) : (
                                                                <Copy className="w-3.5 h-3.5" />
                                                            )}
                                                        </button>
                                                    </div>
                                                </div>
                                                <p className="text-slate-300 leading-relaxed">
                                                    <strong className="text-slate-100">Why flagged:</strong>{' '}
                                                    {event.reason || `The event matched the ${event.threat} detection rule.`}
                                                </p>
                                                <div className="flex flex-wrap gap-2 text-[10px] font-mono">
                                                    {event.mitre ? (
                                                        <span className="rounded border border-violet-500/30 bg-violet-500/10 px-2 py-1 text-violet-200">
                                                            Possible ATT&amp;CK mapping: {event.mitre.id} · {event.mitre.name}
                                                        </span>
                                                    ) : (
                                                        <span className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-slate-400">
                                                            No specific MITRE mapping
                                                        </span>
                                                    )}
                                                    <span className="rounded border border-sky-500/25 bg-sky-500/10 px-2 py-1 text-sky-200">
                                                        {event.direction === 'source_to_destination'
                                                            ? `Source ${event.source_ip} → Destination ${event.destination_ip}`
                                                            : event.direction === 'source_only'
                                                              ? `Source ${event.source_ip} · destination not present`
                                                              : event.direction === 'destination_only'
                                                                ? `Destination ${event.destination_ip} · source not present`
                                                                : `Direction unavailable · line ${event.line}`}
                                                    </span>
                                                </div>
                                                <div className="space-y-1">
                                                    {event.evidence.map((evidence, evidenceIndex) => (
                                                        <div
                                                            key={`${evidence.line}-${evidenceIndex}`}
                                                            className="bg-slate-950/80 p-2.5 rounded-lg border border-slate-800 font-mono text-slate-200 text-[11px] break-all leading-relaxed"
                                                        >
                                                            <span className="mr-2 text-slate-500">LINE {evidence.line}</span>
                                                            {evidence.raw}
                                                        </div>
                                                    ))}
                                                </div>
                                            </div>
                                        ))
                                    ) : (
                                        <p className="text-center py-8 text-slate-400 font-mono text-xs">
                                            {results.flagged_events.length === 0
                                                ? 'Analysis completed; no known detection rules matched this input.'
                                                : filteredEvents.length === 0
                                                  ? 'No flagged events match the current search filter.'
                                                  : 'No detections pass the current minimum-matches threshold.'}
                                        </p>
                                    )}
                                    {triageGroups.length > 200 && (
                                        <p className="text-center text-xs text-slate-400 font-mono">
                                            Showing 200 of {triageGroups.length.toLocaleString()} matching triage cards.
                                            Refine your filter to view the rest.
                                        </p>
                                    )}
                                </div>
                            </div>
                        </motion.div>
                    )}
                </AnimatePresence>
            </div>
        </section>
    );
}
