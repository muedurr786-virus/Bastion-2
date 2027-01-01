import { useEffect, useState } from 'react';
import { Eye, EyeOff, Lock, Moon, ShieldCheck, Sun, User as UserIcon } from 'lucide-react';

interface SignInScreenProps {
  initialized: boolean;
  onSignIn: (identifier: string, password: string) => Promise<void>;
  onSetupAdmin: (identifier: string, password: string, displayName: string) => Promise<void>;
  isSubmitting: boolean;
  error: string | null;
  onClearError: () => void;
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
}

export function SignInScreen({
  initialized,
  onSignIn,
  onSetupAdmin,
  isSubmitting,
  error,
  onClearError,
  theme,
  onToggleTheme,
}: SignInScreenProps) {
  const [mode, setMode] = useState<'signin' | 'setup'>(initialized ? 'signin' : 'setup');
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const [imageFailed, setImageFailed] = useState(false);

  useEffect(() => {
    setMode(initialized ? 'signin' : 'setup');
  }, [initialized]);

  const effectiveMode = initialized ? 'signin' : mode;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    onClearError();

    const cleanId = identifier.trim();
    if (cleanId.length < 3) {
      setLocalError('Enter a valid Admin ID or email (at least 3 characters).');
      return;
    }
    if (!/^[a-zA-Z0-9._@-]+$/.test(cleanId)) {
      setLocalError('Admin ID can only contain letters, numbers, dots, underscores, hyphens, or @.');
      return;
    }
    if (password.length < 6) {
      setLocalError('Password must be at least 6 characters.');
      return;
    }

    if (effectiveMode === 'setup') {
      if (password !== confirmPassword) {
        setLocalError('Passwords do not match.');
        return;
      }
      await onSetupAdmin(cleanId, password, displayName.trim() || cleanId.split('@')[0]);
    } else {
      await onSignIn(cleanId, password);
    }
  };

  const activeError = localError || error;

  return (
    <div className="min-h-screen grid grid-cols-1 lg:grid-cols-12 bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100">
      <div className="lg:col-span-7 flex flex-col justify-between p-8 sm:p-12 lg:p-16">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-5 h-5 text-blue-600 dark:text-blue-500 shrink-0" />
            <span className="font-display text-lg font-semibold tracking-tight whitespace-nowrap">
              Bastion
            </span>
          </div>
          <button
            type="button"
            onClick={onToggleTheme}
            aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
            className="inline-flex items-center justify-center w-9 h-9 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800/60 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
          >
            {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>
        </div>

        <div className="my-10 w-full max-w-md">
          <h1
            className="font-display font-semibold tracking-tight text-slate-900 dark:text-slate-50 leading-[1.15] mb-3"
            style={{ fontSize: 'clamp(1.875rem, 3vw, 2.5rem)', textWrap: 'balance' }}
          >
            {effectiveMode === 'signin' ? 'Administrator Sign In' : 'Create Initial Admin'}
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed mb-6">
            {effectiveMode === 'signin'
              ? 'Sign in with your administrator ID and password. Every login attempt and source IP is logged step-by-step.'
              : 'Set up your sole administrator ID and password. Once created, setup locks permanently and only this admin can sign in.'}
          </p>

          <form onSubmit={handleSubmit} className="space-y-4">
            {effectiveMode === 'setup' && (
              <label className="block">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Admin Name (optional)
                </span>
                <input
                  type="text"
                  autoComplete="name"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="IT Administrator"
                  className="mt-1.5 w-full px-3.5 py-2.5 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#111827] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </label>
            )}

            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Admin ID or Email
              </span>
              <div className="relative mt-1.5">
                <UserIcon className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  required
                  autoComplete="username"
                  value={identifier}
                  onChange={(e) => {
                    setIdentifier(e.target.value);
                    if (localError) setLocalError(null);
                  }}
                  placeholder="IT001 or admin@company.com"
                  className="w-full pl-9 pr-3.5 py-2.5 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#111827] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>
            </label>

            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Password
              </span>
              <div className="relative mt-1.5">
                <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type={showPassword ? 'text' : 'password'}
                  required
                  minLength={6}
                  autoComplete={effectiveMode === 'signin' ? 'current-password' : 'new-password'}
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    if (localError) setLocalError(null);
                  }}
                  placeholder="Enter password"
                  className="w-full pl-9 pr-10 py-2.5 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#111827] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </label>

            {effectiveMode === 'setup' && (
              <label className="block">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Confirm Password
                </span>
                <div className="relative mt-1.5">
                  <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type={showPassword ? 'text' : 'password'}
                    required
                    minLength={6}
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => {
                      setConfirmPassword(e.target.value);
                      if (localError) setLocalError(null);
                    }}
                    placeholder="Re-enter password"
                    className="w-full pl-9 pr-3.5 py-2.5 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#111827] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500"
                  />
                </div>
              </label>
            )}

            {activeError && (
              <div
                role="alert"
                className="p-3.5 rounded-lg border border-red-200 dark:border-red-900/70 bg-red-50/70 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-300 leading-relaxed"
              >
                <p className="font-medium">{activeError}</p>
              </div>
            )}

            <button
              type="submit"
              disabled={isSubmitting}
              className="w-full inline-flex items-center justify-center px-5 py-2.5 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-60 disabled:cursor-not-allowed rounded-lg transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-offset-2 dark:focus-visible:ring-offset-[#0B1120]"
            >
              {isSubmitting
                ? effectiveMode === 'signin'
                  ? 'Verifying credentials...'
                  : 'Creating Admin account...'
                : effectiveMode === 'signin'
                ? 'Sign In as Admin'
                : 'Create Admin & Lock Setup'}
            </button>
          </form>

          <p className="mt-5 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            {effectiveMode === 'setup'
              ? 'Your password is salted and hashed on the server before storage. After creation, this form disappears permanently.'
              : 'Short IDs such as IT001 work directly alongside full email addresses.'}
          </p>
        </div>

        <p className="text-xs text-slate-500 dark:text-slate-500">
          Bastion Server Security Manager
        </p>
      </div>

      <div className="hidden lg:block lg:col-span-5 relative bg-slate-900 overflow-hidden">
        {!imageFailed ? (
          <img
            src="/src/assets/images/signin_datacenter_architecture_1798793864399.jpg"
            alt="Enterprise data center corridor with dark anodized server racks"
            referrerPolicy="no-referrer"
            onError={() => setImageFailed(true)}
            className="w-full h-full object-cover"
          />
        ) : (
          <div className="w-full h-full bg-gradient-to-br from-slate-900 via-slate-800 to-slate-950 flex items-center justify-center p-12">
            <ShieldCheck className="w-20 h-20 text-slate-600" />
          </div>
        )}
        <div
          className="absolute inset-0 bg-gradient-to-t from-slate-950/85 via-slate-950/20 to-transparent"
          aria-hidden="true"
        />
        <div className="absolute bottom-10 left-10 right-10 text-slate-100">
          <p className="text-xs font-medium text-slate-300 mb-2">
            Admin-Only Access
          </p>
          <p className="font-display text-xl font-semibold leading-snug max-w-sm">
            Correlate signatures, contain intrusions, and maintain an immutable action trail.
          </p>
        </div>
      </div>
    </div>
  );
}
