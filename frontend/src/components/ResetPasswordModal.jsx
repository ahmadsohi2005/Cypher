import { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { supabase } from '../utils/supabaseClient';
import {
    Lock,
    Eye,
    EyeOff,
    CheckCircle2,
    AlertTriangle,
    X,
    Check,
} from 'lucide-react';

export default function ResetPasswordModal({ isOpen, onClose, onSuccess }) {
    const [newPassword, setNewPassword] = useState('');
    const [confirmPassword, setConfirmPassword] = useState('');
    const [showPassword, setShowPassword] = useState(false);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState('');
    const [successMessage, setSuccessMessage] = useState('');

    useEffect(() => {
        if (!isOpen) return;
        const handleKeyDown = (e) => {
            if (e.key === 'Escape' && !loading && onClose) {
                onClose();
            }
        };
        window.addEventListener('keydown', handleKeyDown);
        return () => window.removeEventListener('keydown', handleKeyDown);
    }, [isOpen, loading, onClose]);

    const hasMinLength = newPassword.length >= 8;
    const hasNumber = /\d/.test(newPassword);
    const hasSpecial = /[!@#$%^&*(),.?":{}|<>]/.test(newPassword);
    const passwordsMatch = Boolean(newPassword && newPassword === confirmPassword);

    const handleUpdatePassword = async (e) => {
        e.preventDefault();
        setError('');
        setSuccessMessage('');

        if (!hasMinLength) {
            setError('Password must be at least 8 characters long.');
            return;
        }

        if (!passwordsMatch) {
            setError('Passwords do not match.');
            return;
        }

        setLoading(true);

        try {
            const { error: updateError } = await supabase.auth.updateUser({
                password: newPassword,
            });

            if (updateError) {
                setError(updateError.message);
            } else {
                setSuccessMessage('Password updated successfully. Your credentials are now secured.');
                setTimeout(() => {
                    setNewPassword('');
                    setConfirmPassword('');
                    setSuccessMessage('');
                    if (onSuccess) onSuccess();
                    if (onClose) onClose();
                }, 1800);
            }
        } catch (err) {
            setError(err.message || 'An unexpected error occurred.');
        } finally {
            setLoading(false);
        }
    };

    const requirements = [
        { label: 'Minimum 8 characters', met: hasMinLength },
        { label: 'Contains at least one number', met: hasNumber },
        { label: 'Contains special character (!@#$...)', met: hasSpecial },
        { label: 'Passwords match', met: passwordsMatch },
    ];

    return (
        <AnimatePresence>
            {isOpen && (
                <div
                    role="dialog"
                    aria-modal="true"
                    aria-labelledby="reset-password-title"
                    className="fixed inset-0 z-50 flex items-center justify-center p-4"
                >
                    {/* Backdrop */}
                    <motion.div
                        initial={{ opacity: 0 }}
                        animate={{ opacity: 1 }}
                        exit={{ opacity: 0 }}
                        onClick={() => !loading && onClose?.()}
                        className="absolute inset-0 bg-black/75 backdrop-blur-md"
                    />

                    {/* Modal Card */}
                    <motion.div
                        initial={{ opacity: 0, scale: 0.96, y: 12 }}
                        animate={{ opacity: 1, scale: 1, y: 0 }}
                        exit={{ opacity: 0, scale: 0.96, y: 12 }}
                        transition={{ duration: 0.2 }}
                        className="relative z-10 w-full max-w-md bg-slate-900/90 backdrop-blur-2xl border border-slate-700/70 rounded-2xl shadow-[0_24px_80px_rgba(0,0,0,0.7)] p-6 sm:p-8 overflow-hidden"
                    >
                        {/* Ambient Glow & Dot Grid */}
                        <div
                            aria-hidden="true"
                            className="pointer-events-none absolute inset-0 bg-[radial-gradient(#1e293b_1px,transparent_1px)] [background-size:24px_24px] opacity-25"
                        />
                        <div
                            aria-hidden="true"
                            className="pointer-events-none absolute -top-20 -right-20 w-56 h-56 bg-blue-500/15 rounded-full blur-[80px]"
                        />

                        {/* Close Button */}
                        {onClose && (
                            <button
                                type="button"
                                onClick={onClose}
                                disabled={loading}
                                aria-label="Close password reset dialog"
                                className="absolute top-4 right-4 z-20 p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-400"
                            >
                                <X className="w-4 h-4" aria-hidden="true" />
                            </button>
                        )}

                        {/* Header */}
                        <div className="relative z-10 text-center mb-6">
                            <div className="mx-auto w-12 h-12 rounded-xl bg-gradient-to-br from-blue-500/20 to-cyan-400/20 border border-blue-400/35 flex items-center justify-center shadow-[0_0_24px_rgba(59,130,246,0.2)] mb-3">
                                <Lock className="w-5 h-5 text-blue-300" aria-hidden="true" />
                            </div>
                            <h2
                                id="reset-password-title"
                                className="text-xl sm:text-2xl font-bold text-white tracking-tight"
                            >
                                Set New Password
                            </h2>
                            <p className="text-xs text-slate-300 mt-1 font-mono">
                                Password recovery authorized. Enter your new security credentials.
                            </p>
                        </div>

                        {/* Status Messages */}
                        <div aria-live="polite" aria-atomic="true" className="relative z-10">
                            {error && (
                                <div
                                    role="alert"
                                    className="mb-4 p-3 rounded-xl bg-rose-950/45 border border-rose-500/45 text-rose-200 text-xs flex items-start gap-2.5 font-mono"
                                >
                                    <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" aria-hidden="true" />
                                    <span>{error}</span>
                                </div>
                            )}

                            {successMessage && (
                                <div
                                    role="status"
                                    className="mb-4 p-3 rounded-xl bg-emerald-950/40 border border-emerald-500/45 text-emerald-200 text-xs flex items-start gap-2.5 font-mono"
                                >
                                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
                                    <span>{successMessage}</span>
                                </div>
                            )}
                        </div>

                        {/* Form */}
                        <form onSubmit={handleUpdatePassword} className="relative z-10 space-y-4">
                            <div>
                                <label
                                    htmlFor="new-password-input"
                                    className="block text-xs font-medium text-slate-200 mb-1.5"
                                >
                                    New password
                                </label>
                                <div className="relative">
                                    <input
                                        id="new-password-input"
                                        type={showPassword ? 'text' : 'password'}
                                        value={newPassword}
                                        onChange={(e) => setNewPassword(e.target.value)}
                                        placeholder="Enter at least 8 characters"
                                        autoComplete="new-password"
                                        disabled={loading}
                                        required
                                        className="w-full pl-3.5 pr-10 py-2.5 bg-slate-950/75 border border-slate-700 rounded-xl text-white text-sm placeholder-slate-400 focus:border-blue-400 focus:ring-2 focus:ring-blue-500/30 focus:outline-none transition-all font-mono disabled:opacity-50"
                                    />
                                    <button
                                        type="button"
                                        onClick={() => setShowPassword((prev) => !prev)}
                                        aria-label={showPassword ? 'Hide passwords' : 'Show passwords'}
                                        className="absolute inset-y-0 right-0 pr-3 flex items-center text-slate-400 hover:text-white focus:outline-none focus-visible:text-blue-300"
                                    >
                                        {showPassword ? (
                                            <EyeOff className="w-4 h-4" aria-hidden="true" />
                                        ) : (
                                            <Eye className="w-4 h-4" aria-hidden="true" />
                                        )}
                                    </button>
                                </div>
                            </div>

                            <div>
                                <label
                                    htmlFor="confirm-password-input"
                                    className="block text-xs font-medium text-slate-200 mb-1.5"
                                >
                                    Confirm password
                                </label>
                                <input
                                    id="confirm-password-input"
                                    type={showPassword ? 'text' : 'password'}
                                    value={confirmPassword}
                                    onChange={(e) => setConfirmPassword(e.target.value)}
                                    placeholder="Re-type new password"
                                    autoComplete="new-password"
                                    disabled={loading}
                                    required
                                    className="w-full px-3.5 py-2.5 bg-slate-950/75 border border-slate-700 rounded-xl text-white text-sm placeholder-slate-400 focus:border-blue-400 focus:ring-2 focus:ring-blue-500/30 focus:outline-none transition-all font-mono disabled:opacity-50"
                                />
                            </div>

                            {/* Requirements Checklist */}
                            <ul className="p-3.5 bg-slate-950/60 rounded-xl border border-slate-800 space-y-2 text-xs font-mono">
                                {requirements.map((req) => (
                                    <li
                                        key={req.label}
                                        className={`flex items-center gap-2 transition-colors ${
                                            req.met ? 'text-emerald-300' : 'text-slate-400'
                                        }`}
                                    >
                                        <span
                                            className={`w-4 h-4 rounded-full flex items-center justify-center border shrink-0 ${
                                                req.met
                                                    ? 'bg-emerald-500/20 border-emerald-400/50 text-emerald-300'
                                                    : 'bg-slate-900 border-slate-700 text-transparent'
                                            }`}
                                            aria-hidden="true"
                                        >
                                            <Check className="w-2.5 h-2.5" />
                                        </span>
                                        <span>{req.label}</span>
                                    </li>
                                ))}
                            </ul>

                            <button
                                type="submit"
                                disabled={loading || !hasMinLength || !passwordsMatch}
                                className="w-full py-3 bg-gradient-to-r from-blue-600 to-cyan-500 hover:from-blue-500 hover:to-cyan-400 text-white font-semibold rounded-xl shadow-[0_8px_24px_rgba(59,130,246,0.28)] disabled:opacity-50 disabled:cursor-not-allowed disabled:shadow-none focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-300 transition-all text-sm flex items-center justify-center gap-2"
                            >
                                {loading ? 'Securing credentials...' : 'Confirm & Save Password'}
                            </button>
                        </form>
                    </motion.div>
                </div>
            )}
        </AnimatePresence>
    );
}
