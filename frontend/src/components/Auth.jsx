import { useState, useEffect, useCallback, useMemo } from "react";
import { supabase } from "../utils/supabaseClient";
import {
  Shield,
  ShieldCheck,
  KeyRound,
  Mail,
  AlertTriangle,
  CheckCircle2,
  Lock,
  ArrowLeft,
  Clock,
  Eye,
  EyeOff,
  HelpCircle,
  Activity,
  Fingerprint,
  X,
} from "lucide-react";
import ThemeSelector from "./ThemeSelector";

const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_DURATION_SECONDS = 300; // 5 minutes
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function getPasswordStrength(pw) {
  if (!pw) return { score: 0, label: "", color: "bg-slate-700" };
  let score = 0;
  if (pw.length >= 8) score += 1;
  if (pw.length >= 12) score += 1;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score += 1;
  if (/\d/.test(pw)) score += 1;
  if (/[^A-Za-z0-9]/.test(pw)) score += 1;

  if (score <= 1) return { score: 1, label: "Weak", color: "bg-rose-500" };
  if (score <= 2) return { score: 2, label: "Fair", color: "bg-amber-400" };
  if (score <= 3) return { score: 3, label: "Good", color: "bg-sky-400" };
  return { score: 4, label: "Strong", color: "bg-emerald-400" };
}

export default function Auth({
  onLogin,
  sessionExpiredMessage = "",
  theme,
  onThemeChange,
}) {
  const [mode, setMode] = useState("login"); // 'login' | 'signup' | 'forgot'
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");
  const [successMessage, setSuccessMessage] = useState("");
  const [loading, setLoading] = useState(false);
  const [showHelp, setShowHelp] = useState(false);

  // Rate Limiting / Brute Force State
  const [remainingAttempts, setRemainingAttempts] =
    useState(MAX_FAILED_ATTEMPTS);
  const [lockoutTimer, setLockoutTimer] = useState(0);

  const getStorageKey = useCallback(
    () => `cypher_rate_limit_${(email || "anonymous").trim().toLowerCase()}`,
    [email],
  );

  const checkLockout = useCallback(() => {
    try {
      const raw = localStorage.getItem(getStorageKey());
      if (!raw) {
        setRemainingAttempts(MAX_FAILED_ATTEMPTS);
        setLockoutTimer(0);
        return false;
      }
      const data = JSON.parse(raw);
      const now = Math.floor(Date.now() / 1000);
      if (data.lockedUntil && data.lockedUntil > now) {
        setLockoutTimer(data.lockedUntil - now);
        setRemainingAttempts(0);
        return true;
      }
      if (data.lockedUntil && data.lockedUntil <= now) {
        localStorage.removeItem(getStorageKey());
        setRemainingAttempts(MAX_FAILED_ATTEMPTS);
        setLockoutTimer(0);
        return false;
      }
      const attempts = data.attempts || 0;
      setRemainingAttempts(Math.max(0, MAX_FAILED_ATTEMPTS - attempts));
    } catch (e) {
      console.error("Failed to read rate limiting state:", e);
    }
    return false;
  }, [getStorageKey]);

  useEffect(() => {
    const timer = window.setTimeout(checkLockout, 0);
    return () => window.clearTimeout(timer);
  }, [checkLockout]);

  useEffect(() => {
    if (lockoutTimer <= 0) return;
    const timer = setInterval(() => {
      setLockoutTimer((prev) => {
        if (prev <= 1) {
          clearInterval(timer);
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(timer);
  }, [lockoutTimer]);

  const formatTime = (seconds) => {
    const mins = Math.floor(seconds / 60);
    const secs = seconds % 60;
    return `${mins}m ${secs < 10 ? "0" : ""}${secs}s`;
  };

  const recordFailedAttempt = () => {
    try {
      const key = getStorageKey();
      const raw = localStorage.getItem(key);
      const now = Math.floor(Date.now() / 1000);
      const attempts = raw ? (JSON.parse(raw).attempts || 0) + 1 : 1;

      if (attempts >= MAX_FAILED_ATTEMPTS) {
        const lockedUntil = now + LOCKOUT_DURATION_SECONDS;
        localStorage.setItem(key, JSON.stringify({ attempts, lockedUntil }));
        setLockoutTimer(LOCKOUT_DURATION_SECONDS);
        setRemainingAttempts(0);
        setError("Too many failed attempts. Access paused for 5 minutes.");
      } else {
        localStorage.setItem(key, JSON.stringify({ attempts }));
        const left = MAX_FAILED_ATTEMPTS - attempts;
        setRemainingAttempts(left);
        setError(
          `Incorrect email or password. ${left} attempt${left === 1 ? "" : "s"} left.`,
        );
      }
    } catch (e) {
      console.error("Failed to record attempt:", e);
    }
  };

  const clearLockout = () => {
    try {
      localStorage.removeItem(getStorageKey());
      setRemainingAttempts(MAX_FAILED_ATTEMPTS);
      setLockoutTimer(0);
    } catch (e) {
      console.error(e);
    }
  };

  const switchMode = (nextMode) => {
    setMode(nextMode);
    setError("");
    setSuccessMessage("");
    setShowPassword(false);
  };

  const trimmedEmail = email.trim();
  const isEmailValid = EMAIL_REGEX.test(trimmedEmail);
  const isPasswordValid =
    mode === "forgot"
      ? true
      : mode === "signup"
        ? password.length >= 8
        : password.length > 0;
  const isLocked = mode === "login" && lockoutTimer > 0;
  const canSubmit = isEmailValid && isPasswordValid && !loading && !isLocked;

  const strength = useMemo(() => getPasswordStrength(password), [password]);
  const lockoutProgress = Math.round(
    (lockoutTimer / LOCKOUT_DURATION_SECONDS) * 100,
  );

  const handleAuth = async (e) => {
    e.preventDefault();
    setError("");
    setSuccessMessage("");

    if (isLocked) {
      setError(`Account locked. Please wait ${formatTime(lockoutTimer)}.`);
      return;
    }
    if (!isEmailValid) {
      setError("Enter a valid operator email address.");
      return;
    }
    if (mode === "signup" && password.length < 8) {
      setError("Password must be at least 8 characters long.");
      return;
    }

    setLoading(true);

    try {
      if (mode === "signup") {
        const { data, error: signUpError } = await supabase.auth.signUp({
          email: trimmedEmail,
          password,
        });

        if (signUpError) {
          setError(signUpError.message);
        } else if (data.session) {
          clearLockout();
          onLogin(data.session);
        } else {
          setSuccessMessage("Verification link sent. Check your inbox.");
        }
      } else if (mode === "login") {
        const { data, error: signInError } =
          await supabase.auth.signInWithPassword({
            email: trimmedEmail,
            password,
          });

        if (signInError) {
          recordFailedAttempt();
        } else if (data.session) {
          clearLockout();
          onLogin(data.session);
        }
      } else if (mode === "forgot") {
        const { error: resetError } = await supabase.auth.resetPasswordForEmail(
          trimmedEmail,
          {
            redirectTo: `${window.location.origin}`,
          },
        );

        if (resetError) {
          setError(resetError.message);
        } else {
          setSuccessMessage(
            "Recovery link sent. Check your inbox or spam folder.",
          );
        }
      }
    } catch (err) {
      setError(err.message || "An unexpected error occurred.");
    } finally {
      setLoading(false);
    }
  };

  const headingText = {
    signup: "Create operator account",
    login: "Welcome back",
    forgot: "Reset your password",
  }[mode];

  const subheadingText = {
    signup: "Register credentials to access CYPHER.",
    login: "Sign in to the CYPHER operational console.",
    forgot: "Enter your email for a recovery link.",
  }[mode];

  return (
    <div className="h-dvh w-full flex flex-col bg-[#030712] text-slate-100 relative overflow-hidden font-sans">
      {/* Ambient background glow + subtle dot grid */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 bg-[radial-gradient(#1e293b_1px,transparent_1px)] [background-size:24px_24px] opacity-35"
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -top-32 -left-32 w-[30rem] h-[30rem] bg-blue-600/15 rounded-full blur-[130px]"
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -bottom-32 -right-32 w-[28rem] h-[28rem] bg-cyan-500/10 rounded-full blur-[130px]"
      />

      {/* Header */}
      <header className="relative z-10 w-full shrink-0 px-6 sm:px-10 py-3.5 flex items-center justify-between">
        <button
          type="button"
          onClick={() => switchMode("login")}
          className="inline-flex items-center gap-2.5 text-white hover:text-cyan-300 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 rounded-lg px-1 py-0.5"
          aria-label="CYPHER home — return to sign in"
        >
          <span className="w-7 h-7 rounded-lg bg-gradient-to-br from-blue-500 to-cyan-400 p-[1px] shadow-[0_0_16px_rgba(34,211,238,0.25)]">
            <span className="w-full h-full rounded-[7px] bg-slate-950 flex items-center justify-center">
              <Shield
                className="w-3.5 h-3.5 text-cyan-300"
                aria-hidden="true"
              />
            </span>
          </span>
          <span className="font-mono font-bold tracking-[0.18em] text-sm">
            CYPHER
          </span>
        </button>

        <nav aria-label="Authentication help and appearance" className="flex items-center gap-2">
          <ThemeSelector
            theme={theme}
            onThemeChange={onThemeChange}
            className="max-w-[9rem] px-2 py-1.5"
          />
          <button
            type="button"
            onClick={() => setShowHelp(true)}
            aria-haspopup="dialog"
            aria-expanded={showHelp}
            className="inline-flex items-center gap-1.5 text-xs sm:text-sm text-slate-300 hover:text-white bg-slate-900/70 hover:bg-slate-800/80 border border-slate-700/80 rounded-lg px-3 py-1.5 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          >
            <HelpCircle className="w-4 h-4 text-cyan-300" aria-hidden="true" />
            <span>Help & FAQ</span>
          </button>
        </nav>
      </header>

      {/* Main Single-Screen Split Layout */}
      <main className="relative z-10 flex-1 min-h-0 w-full max-w-6xl mx-auto px-6 sm:px-10 py-2 grid lg:grid-cols-12 gap-8 lg:gap-12 items-center">
        {/* Left Brand Panel (Desktop) */}
        <section
          aria-label="Platform overview"
          className="hidden lg:flex lg:col-span-5 flex-col justify-center space-y-6 pr-2"
        >
          <div className="space-y-4">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-xs font-mono">
              <span
                className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"
                aria-hidden="true"
              />
              <span>Console Operational • Protected Access</span>
            </div>

            <h2 className="text-3xl xl:text-4xl font-bold tracking-tight text-white leading-[1.15]">
              Operational security,
              <span className="block bg-gradient-to-r from-blue-400 via-cyan-300 to-emerald-300 bg-clip-text text-transparent">
                built for clarity.
              </span>
            </h2>

            <p className="text-sm xl:text-base text-slate-300 max-w-md leading-relaxed">
              Authenticate to monitor alerts, manage active sessions, and access
              your SOC workspace with brute-force protection.
            </p>
          </div>

          <ul className="space-y-3">
            <li className="flex items-start gap-3">
              <span className="mt-0.5 w-8 h-8 rounded-lg bg-blue-500/10 border border-blue-400/20 flex items-center justify-center shrink-0">
                <ShieldCheck
                  className="w-4 h-4 text-blue-300"
                  aria-hidden="true"
                />
              </span>
              <div>
                <p className="text-sm font-semibold text-white">
                  Brute-force lockout
                </p>
                <p className="text-xs text-slate-400">
                  Pauses login for 5 minutes after {MAX_FAILED_ATTEMPTS} failed
                  tries.
                </p>
              </div>
            </li>
            <li className="flex items-start gap-3">
              <span className="mt-0.5 w-8 h-8 rounded-lg bg-cyan-500/10 border border-cyan-400/20 flex items-center justify-center shrink-0">
                <Fingerprint
                  className="w-4 h-4 text-cyan-300"
                  aria-hidden="true"
                />
              </span>
              <div>
                <p className="text-sm font-semibold text-white">
                  Session-aware access
                </p>
                <p className="text-xs text-slate-400">
                  Clear expiry alerts let you re-authenticate smoothly.
                </p>
              </div>
            </li>
            <li className="flex items-start gap-3">
              <span className="mt-0.5 w-8 h-8 rounded-lg bg-emerald-500/10 border border-emerald-400/20 flex items-center justify-center shrink-0">
                <Activity
                  className="w-4 h-4 text-emerald-300"
                  aria-hidden="true"
                />
              </span>
              <div>
                <p className="text-sm font-semibold text-white">
                  Real-time status feedback
                </p>
                <p className="text-xs text-slate-400">
                  Inline validation, attempt counters, and instant recovery.
                </p>
              </div>
            </li>
          </ul>
        </section>

        {/* Right Authentication Card */}
        <section className="lg:col-span-7 flex justify-center lg:justify-end">
          <div className="w-full max-w-md bg-slate-900/75 backdrop-blur-2xl border border-slate-700/70 rounded-2xl shadow-[0_24px_80px_rgba(0,0,0,0.65)] p-6 sm:p-7">
            {/* Segmented Mode Switcher */}
            {mode !== "forgot" && (
              <div
                role="tablist"
                aria-label="Authentication mode"
                className="grid grid-cols-2 p-1 mb-5 rounded-xl bg-slate-950/80 border border-slate-800"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === "login"}
                  onClick={() => switchMode("login")}
                  className={`py-1.5 text-sm font-medium rounded-lg transition-all focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                    mode === "login"
                      ? "bg-slate-800 text-white shadow-sm"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  Sign In
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === "signup"}
                  onClick={() => switchMode("signup")}
                  className={`py-1.5 text-sm font-medium rounded-lg transition-all focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                    mode === "signup"
                      ? "bg-slate-800 text-white shadow-sm"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  Request Access
                </button>
              </div>
            )}

            {/* Heading */}
            <div className="mb-4">
              <h1 className="text-2xl font-bold text-white tracking-tight">
                {headingText}
              </h1>
              <p className="text-sm text-slate-300 mt-1">{subheadingText}</p>
            </div>

            {/* Session Expired Banner */}
            {sessionExpiredMessage && (
              <div
                role="status"
                aria-live="polite"
                className="mb-3.5 text-xs p-3 rounded-xl border bg-amber-950/40 border-amber-500/40 text-amber-200 flex items-start gap-2"
              >
                <Clock
                  className="w-4 h-4 shrink-0 text-amber-400 mt-0.5"
                  aria-hidden="true"
                />
                <span>{sessionExpiredMessage}</span>
              </div>
            )}

            {/* Lockout Cooldown Banner */}
            {isLocked && (
              <div
                role="alert"
                aria-live="assertive"
                className="mb-3.5 p-3 rounded-xl bg-rose-950/45 border border-rose-500/50 text-rose-100 text-xs space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 font-semibold text-rose-300">
                    <Lock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                    <span>Access locked</span>
                  </div>
                  <span className="font-mono font-bold text-rose-200">
                    {formatTime(lockoutTimer)}
                  </span>
                </div>
                <div className="w-full h-1.5 bg-rose-950 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-rose-400 transition-all duration-1000 ease-linear"
                    style={{ width: `${lockoutProgress}%` }}
                  />
                </div>
              </div>
            )}

            {/* Live Status Region */}
            <div aria-live="polite" aria-atomic="true">
              {error && (
                <div
                  role="alert"
                  className="mb-3.5 text-xs p-3 rounded-xl border bg-rose-950/40 border-rose-500/45 text-rose-200 flex items-start gap-2"
                >
                  <AlertTriangle
                    className="w-4 h-4 shrink-0 mt-0.5 text-rose-400"
                    aria-hidden="true"
                  />
                  <span>{error}</span>
                </div>
              )}

              {successMessage && (
                <div
                  role="status"
                  className="mb-3.5 text-xs p-3 rounded-xl border bg-emerald-950/40 border-emerald-500/45 text-emerald-200 flex items-start gap-2"
                >
                  <CheckCircle2
                    className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400"
                    aria-hidden="true"
                  />
                  <span>{successMessage}</span>
                </div>
              )}
            </div>

            {/* Form */}
            <form onSubmit={handleAuth} noValidate className="space-y-4">
              {/* Email */}
              <div>
                <label
                  htmlFor="operator-email"
                  className="block text-sm font-medium text-slate-200 mb-1"
                >
                  Operator email
                </label>
                <div className="relative">
                  <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none">
                    <Mail
                      className="h-4 w-4 text-slate-400"
                      aria-hidden="true"
                    />
                  </div>
                  <input
                    id="operator-email"
                    name="email"
                    type="email"
                    autoComplete="email"
                    placeholder="analyst@organization.com"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    disabled={loading || isLocked}
                    aria-invalid={email.length > 0 && !isEmailValid}
                    aria-describedby="email-hint"
                    className="w-full pl-10 pr-4 py-2.5 bg-slate-950/80 border border-slate-700 rounded-xl text-white text-base placeholder-slate-400 focus:border-cyan-400 focus:ring-2 focus:ring-cyan-500/30 focus:outline-none transition-all disabled:opacity-50"
                    required
                  />
                </div>
                <p
                  id="email-hint"
                  className={`mt-1 text-xs ${
                    email.length > 0 && !isEmailValid
                      ? "text-rose-300"
                      : "text-slate-400"
                  }`}
                >
                  {email.length > 0 && !isEmailValid
                    ? "Enter a valid email address (e.g., name@domain.com)."
                    : "Use your registered operator email."}
                </p>
              </div>

              {/* Password */}
              {mode !== "forgot" && (
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label
                      htmlFor="operator-password"
                      className="block text-sm font-medium text-slate-200"
                    >
                      Password
                    </label>
                    {mode === "login" && (
                      <button
                        type="button"
                        onClick={() => switchMode("forgot")}
                        className="text-xs font-medium text-cyan-300 hover:text-cyan-200 hover:underline underline-offset-2 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 rounded px-1"
                      >
                        Forgot password?
                      </button>
                    )}
                  </div>
                  <div className="relative">
                    <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none">
                      <KeyRound
                        className="h-4 w-4 text-slate-400"
                        aria-hidden="true"
                      />
                    </div>
                    <input
                      id="operator-password"
                      name="password"
                      type={showPassword ? "text" : "password"}
                      autoComplete={
                        mode === "signup" ? "new-password" : "current-password"
                      }
                      placeholder={
                        mode === "signup"
                          ? "Minimum 8 characters"
                          : "Enter your password"
                      }
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      disabled={loading || isLocked}
                      aria-invalid={
                        mode === "signup" &&
                        password.length > 0 &&
                        !isPasswordValid
                      }
                      aria-describedby="password-hint"
                      className="w-full pl-10 pr-12 py-2.5 bg-slate-950/80 border border-slate-700 rounded-xl text-white text-base placeholder-slate-400 focus:border-cyan-400 focus:ring-2 focus:ring-cyan-500/30 focus:outline-none transition-all disabled:opacity-50"
                      required
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      aria-label={
                        showPassword ? "Hide password" : "Show password"
                      }
                      className="absolute inset-y-0 right-0 pr-3.5 flex items-center text-slate-300 hover:text-white transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 rounded-r-xl"
                    >
                      {showPassword ? (
                        <EyeOff className="h-4 w-4" aria-hidden="true" />
                      ) : (
                        <Eye className="h-4 w-4" aria-hidden="true" />
                      )}
                    </button>
                  </div>

                  <div id="password-hint" className="mt-1.5">
                    {mode === "signup" && password.length > 0 ? (
                      <div className="space-y-1">
                        <div className="flex gap-1.5">
                          {[1, 2, 3, 4].map((step) => (
                            <div
                              key={step}
                              className={`h-1 flex-1 rounded-full transition-colors ${
                                strength.score >= step
                                  ? strength.color
                                  : "bg-slate-700"
                              }`}
                            />
                          ))}
                        </div>
                        <div className="flex justify-between text-xs text-slate-400">
                          <span>
                            {password.length < 8
                              ? "Add at least 8 characters."
                              : "Minimum length met."}
                          </span>
                          <span className="text-slate-200 font-medium">
                            {strength.label}
                          </span>
                        </div>
                      </div>
                    ) : (
                      <div className="flex justify-between items-center text-xs">
                        <span className="text-slate-400">
                          {mode === "signup"
                            ? "Use 8+ characters with letters & numbers."
                            : "Passwords are case-sensitive."}
                        </span>
                        {mode === "login" &&
                          remainingAttempts < MAX_FAILED_ATTEMPTS &&
                          lockoutTimer === 0 && (
                            <span className="text-amber-300 font-medium">
                              {remainingAttempts} left
                            </span>
                          )}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* Submit */}
              <button
                type="submit"
                disabled={!canSubmit}
                className="w-full py-3 bg-gradient-to-r from-blue-600 to-cyan-500 hover:from-blue-500 hover:to-cyan-400 text-white font-semibold rounded-xl shadow-[0_10px_28px_rgba(14,165,233,0.28)] hover:shadow-[0_12px_34px_rgba(34,211,238,0.38)] disabled:opacity-50 disabled:cursor-not-allowed disabled:shadow-none focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-900 transition-all duration-200 flex justify-center items-center gap-2 text-sm tracking-wide"
              >
                {loading ? (
                  <>
                    <svg
                      className="animate-spin h-4 w-4 text-white"
                      fill="none"
                      viewBox="0 0 24 24"
                      aria-hidden="true"
                    >
                      <circle
                        className="opacity-25"
                        cx="12"
                        cy="12"
                        r="10"
                        stroke="currentColor"
                        strokeWidth="4"
                      />
                      <path
                        className="opacity-75"
                        fill="currentColor"
                        d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"
                      />
                    </svg>
                    <span>Verifying credentials...</span>
                  </>
                ) : (
                  <>
                    {mode === "signup" && "Create account"}
                    {mode === "login" && "Sign in to console"}
                    {mode === "forgot" && "Send reset link"}
                  </>
                )}
              </button>

              {mode === "forgot" && (
                <button
                  type="button"
                  onClick={() => switchMode("login")}
                  className="w-full py-2.5 border border-slate-700 text-slate-200 hover:text-white hover:bg-slate-800/60 rounded-xl text-sm inline-flex items-center justify-center gap-2 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                >
                  <ArrowLeft className="w-4 h-4" aria-hidden="true" />
                  <span>Back to sign in</span>
                </button>
              )}
            </form>
          </div>
        </section>
      </main>

      {/* Floating Help & FAQ Modal (does not push page height) */}
      {showHelp && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="help-dialog-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4"
          onClick={() => setShowHelp(false)}
        >
          <div
            className="w-full max-w-sm bg-slate-900 border border-slate-700 rounded-2xl shadow-2xl p-6 space-y-3"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between">
              <h3
                id="help-dialog-title"
                className="font-semibold text-white text-sm uppercase tracking-wider font-mono"
              >
                Quick Help & FAQ
              </h3>
              <button
                type="button"
                onClick={() => setShowHelp(false)}
                aria-label="Close help dialog"
                className="text-slate-400 hover:text-white rounded-lg p-1 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>
            <p className="text-sm text-slate-300">
              <strong className="text-white">Locked out?</strong> Login pauses
              for 5 minutes after {MAX_FAILED_ATTEMPTS} failed tries.
            </p>
            <p className="text-sm text-slate-300">
              <strong className="text-white">No reset email?</strong> Check
              spam/junk folders or confirm the exact email address entered.
            </p>
          </div>
        </div>
      )}
    </div>
  );
}
