import { useCallback, useEffect, useMemo, useState, type FormEvent, type ReactNode } from 'react';
import { formatEther, isAddress, parseEther, type Address } from 'viem';
import logo from '../../assets/icon-256.png';
import * as W from './wallet.ts';

const EXPLORER = 'https://apescan.io';
const IDLE_LOCK_MS = 15 * 60_000;

type View = 'welcome' | 'create' | 'restore' | 'unlock' | 'home';

export default function App() {
  const [view, setView] = useState<View>(W.hasWallet() ? 'unlock' : 'welcome');
  const [session, setSession] = useState<W.Session | null>(null);
  const [syncError, setSyncError] = useState('');

  const enter = useCallback(async (s: W.Session) => {
    try {
      s = await W.sync(s);
      setSyncError('');
    } catch (e) {
      setSyncError((e as Error).message);
    }
    setSession(s);
    setView('home');
  }, []);

  const lock = useCallback(() => {
    setSession((s) => (s && W.lock(s), null));
    setView('unlock');
  }, []);

  useEffect(() => {
    if (!session) return;
    let t = setTimeout(lock, IDLE_LOCK_MS);
    const reset = () => (clearTimeout(t), (t = setTimeout(lock, IDLE_LOCK_MS)));
    const events = ['pointerdown', 'keydown'] as const;
    events.forEach((e) => window.addEventListener(e, reset));
    return () => (clearTimeout(t), events.forEach((e) => window.removeEventListener(e, reset)));
  }, [session, lock]);

  return (
    <div className="shell">
      <header className="top">
        <div className="brand">
          <img src={logo} alt="" width={28} height={28} />
          <span>Quanta</span>
        </div>
        {session && (
          <button className="ghost" onClick={lock}>
            Lock
          </button>
        )}
      </header>
      <main>
        {view === 'welcome' && <Welcome onCreate={() => setView('create')} onRestore={() => setView('restore')} />}
        {view === 'create' && <Create onDone={enter} onBack={() => setView('welcome')} />}
        {view === 'restore' && <Restore onDone={enter} onBack={() => setView(W.hasWallet() ? 'unlock' : 'welcome')} />}
        {view === 'unlock' && <Unlock onDone={enter} onRestore={() => setView('restore')} />}
        {view === 'home' && session && (
          <Home session={session} setSession={setSession} syncError={syncError} onRetry={() => enter(session)} />
        )}
      </main>
      <footer className="foot">
        Unaudited software on ApeChain mainnet. Keep only small amounts here.{' '}
        <a href="https://github.com/dilukangelosl/quanta" target="_blank" rel="noreferrer">
          Source
        </a>
      </footer>
    </div>
  );
}

function Card({ title, children, aside }: { title?: string; children: ReactNode; aside?: ReactNode }) {
  return (
    <section className="card">
      {title && (
        <div className="card-head">
          <h2>{title}</h2>
          {aside}
        </div>
      )}
      {children}
    </section>
  );
}

function Welcome({ onCreate, onRestore }: { onCreate: () => void; onRestore: () => void }) {
  return (
    <div className="hero">
      <img src={logo} alt="Quanta" width={96} height={96} />
      <h1>A wallet a quantum computer can't open.</h1>
      <p className="lede">
        Quanta signs with hash based keys instead of elliptic curves. There is no ECDSA anywhere in your account, so
        Shor's algorithm has nothing to attack.
      </p>
      <div className="stack">
        <button onClick={onCreate}>Create a new wallet</button>
        <button className="secondary" onClick={onRestore}>
          I have a recovery phrase
        </button>
      </div>
    </div>
  );
}

function Generating({ label }: { label: string }) {
  return (
    <Card>
      <div className="generating">
        <div className="lattice" aria-hidden>
          {Array.from({ length: 16 }, (_, i) => (
            <span key={i} style={{ animationDelay: `${(i % 4) * 90 + Math.floor(i / 4) * 60}ms` }} />
          ))}
        </div>
        <p>{label}</p>
        <p className="muted small">This runs entirely in your browser and takes a few seconds.</p>
      </div>
    </Card>
  );
}

function PasswordFields({ onSubmit, cta }: { onSubmit: (pw: string) => void; cta: string }) {
  const [pw, setPw] = useState('');
  const [pw2, setPw2] = useState('');
  const err = pw.length > 0 && pw.length < 10 ? 'Use at least 10 characters' : pw2 && pw !== pw2 ? "Passwords don't match" : '';
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (!err && pw.length >= 10 && pw === pw2) onSubmit(pw);
      }}
    >
      <label>
        Password
        <input type="password" autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} autoFocus />
      </label>
      <label>
        Confirm password
        <input type="password" autoComplete="new-password" value={pw2} onChange={(e) => setPw2(e.target.value)} />
      </label>
      <p className="muted small">
        Encrypts your keys on this device only. It cannot recover your wallet, your recovery phrase can.
      </p>
      {err && <p className="error">{err}</p>}
      <button type="submit" disabled={!!err || pw.length < 10 || pw !== pw2}>
        {cta}
      </button>
    </form>
  );
}

function Create({ onDone, onBack }: { onDone: (s: W.Session) => void; onBack: () => void }) {
  const words = useMemo(() => W.newMnemonic().split(' '), []);
  const quiz = useMemo(() => {
    const picks = new Set<number>();
    while (picks.size < 3) picks.add(crypto.getRandomValues(new Uint32Array(1))[0] % 24);
    return [...picks].sort((a, b) => a - b);
  }, []);
  const [step, setStep] = useState<'show' | 'check' | 'password' | 'busy'>('show');
  const [saved, setSaved] = useState(false);
  const [answers, setAnswers] = useState<Record<number, string>>({});
  const [error, setError] = useState('');
  const correct = quiz.every((i) => answers[i]?.trim().toLowerCase() === words[i]);

  async function finish(pw: string) {
    setStep('busy');
    try {
      onDone(await W.createWallet(words.join(' '), pw, false));
    } catch (e) {
      setError((e as Error).message);
      setStep('password');
    }
  }

  if (step === 'busy') return <Generating label="Generating 1,024 one time signing keys" />;

  return (
    <Card title={step === 'show' ? 'Your recovery phrase' : step === 'check' ? 'Check your backup' : 'Set a password'}>
      {step === 'show' && (
        <>
          <p className="muted">
            These 24 words are your wallet. Write them on paper in order and keep them offline. Anyone with them can
            take your funds, and nobody can restore them for you.
          </p>
          <ol className="words">
            {words.map((w, i) => (
              <li key={i}>
                <span>{i + 1}</span>
                {w}
              </li>
            ))}
          </ol>
          <label className="check">
            <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />I wrote all 24 words
            down
          </label>
          <div className="row">
            <button className="secondary" onClick={onBack}>
              Back
            </button>
            <button disabled={!saved} onClick={() => setStep('check')}>
              Continue
            </button>
          </div>
        </>
      )}
      {step === 'check' && (
        <form onSubmit={(e) => (e.preventDefault(), correct && setStep('password'))}>
          <p className="muted">Type these words from your paper copy.</p>
          {quiz.map((i) => (
            <label key={i}>
              Word #{i + 1}
              <input
                autoComplete="off"
                spellCheck={false}
                value={answers[i] ?? ''}
                onChange={(e) => setAnswers({ ...answers, [i]: e.target.value })}
              />
            </label>
          ))}
          <div className="row">
            <button type="button" className="secondary" onClick={() => setStep('show')}>
              Show words again
            </button>
            <button type="submit" disabled={!correct}>
              Continue
            </button>
          </div>
        </form>
      )}
      {step === 'password' && (
        <>
          {error && <p className="error">{error}</p>}
          <PasswordFields onSubmit={finish} cta="Create wallet" />
        </>
      )}
    </Card>
  );
}

function Restore({ onDone, onBack }: { onDone: (s: W.Session) => void; onBack: () => void }) {
  const [phrase, setPhrase] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const valid = W.isValidMnemonic(phrase);
  const replacing = W.hasWallet();

  async function finish(pw: string) {
    setBusy(true);
    setError('');
    try {
      onDone(await W.createWallet(phrase, pw, true));
    } catch (e) {
      setError((e as Error).message);
      setBusy(false);
    }
  }

  if (busy) return <Generating label="Rebuilding your keys and checking the chain" />;

  return (
    <Card title="Restore from recovery phrase">
      {replacing && <p className="warn">This replaces the wallet stored in this browser.</p>}
      <label>
        Recovery phrase
        <textarea
          rows={4}
          spellCheck={false}
          autoComplete="off"
          value={phrase}
          onChange={(e) => setPhrase(e.target.value)}
          placeholder="24 words separated by spaces"
        />
      </label>
      {phrase && !valid && <p className="muted small">Not a valid 24 word phrase yet.</p>}
      <div className="note">
        <strong>Only restore if your old device is gone or wiped.</strong> Two devices signing with the same keys is
        the one way this kind of wallet can be broken. After restoring, rotate your key from the home screen.
      </div>
      {error && <p className="error">{error}</p>}
      {valid ? (
        <PasswordFields onSubmit={finish} cta="Restore wallet" />
      ) : (
        <button className="secondary" onClick={onBack}>
          Back
        </button>
      )}
    </Card>
  );
}

function Unlock({ onDone, onRestore }: { onDone: (s: W.Session) => void; onRestore: () => void }) {
  const [pw, setPw] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      onDone(await W.unlock(pw));
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  }

  return (
    <Card title="Welcome back">
      <form onSubmit={submit}>
        <label>
          Password
          <input type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} autoFocus />
        </label>
        {error && <p className="error">{error}</p>}
        <button type="submit" disabled={busy || !pw}>
          {busy ? 'Unlocking' : 'Unlock'}
        </button>
      </form>
      <button className="link" onClick={onRestore}>
        Forgot password? Restore with your recovery phrase
      </button>
    </Card>
  );
}

const short = (a: string) => `${a.slice(0, 6)}…${a.slice(-4)}`;
const fmt = (wei: bigint) => {
  const [i, d = ''] = formatEther(wei).split('.');
  const frac = d.slice(0, 4).replace(/0+$/, '');
  return Number(i).toLocaleString() + (frac ? '.' + frac : '');
};

function Home({
  session,
  setSession,
  syncError,
  onRetry,
}: {
  session: W.Session;
  setSession: (s: W.Session) => void;
  syncError: string;
  onRetry: () => void;
}) {
  const [bal, setBal] = useState<bigint | null>(null);
  const [deployed, setDeployed] = useState<boolean | null>(null);
  const [acts, setActs] = useState(W.activity());
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState<'' | 'send' | 'rotate'>('');
  const [left, setLeft] = useState<number | null>(null);
  const sendable = left !== null && left > W.RESERVE;

  const refresh = useCallback(async () => {
    const [b, code] = await Promise.all([
      W.balance(session.address),
      W.publicClient.getCode({ address: session.address }),
    ]).catch(() => [null, null] as const);
    if (b !== null) setBal(b);
    if (code !== null) setDeployed(!!code && code !== '0x');
    await W.reconcile(session.address).catch(() => {});
    setActs(W.activity());
    setLeft(await W.remaining(session));
  }, [session]);

  useEffect(() => {
    refresh();
    const t = setInterval(refresh, 8000);
    return () => clearInterval(t);
  }, [refresh]);

  async function copy() {
    await navigator.clipboard.writeText(session.address);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  async function doRotate() {
    if (!confirm('Generate a fresh key tree and switch your account to it? This costs a small network fee.')) return;
    setBusy('rotate');
    try {
      setSession(await W.rotate(session));
    } catch (e) {
      alert((e as Error).message);
    } finally {
      setBusy('');
      refresh();
    }
  }

  return (
    <div className="home">
      {syncError && (
        <div className="note">
          <strong>Could not verify your account.</strong> {syncError} Sending is paused until this clears.{' '}
          <button className="link" onClick={onRetry}>
            Try again
          </button>
        </div>
      )}
      <Card>
        <p className="muted small">Balance</p>
        <p className="balance">
          {bal === null ? '…' : fmt(bal)} <span>APE</span>
        </p>
        <button className="address" onClick={copy} title="Copy address">
          <code>{session.address}</code>
          <span>{copied ? 'Copied' : 'Copy'}</span>
        </button>
        {deployed === false && (
          <p className="muted small">
            Send APE to this address to get started. Your first transaction also activates the account on chain, which
            costs a one time fee of roughly 0.2 APE.
          </p>
        )}
      </Card>

      <SendCard
        session={session}
        balance={bal}
        disabled={busy !== '' || !sendable || !!syncError}
        onBusy={(b) => setBusy(b ? 'send' : '')}
        onDone={refresh}
      />

      <Card
        title="Key health"
        aside={left !== null && <span className={`pill ${left < W.ROTATE_BELOW ? 'bad' : 'ok'}`}>{left} left</span>}
      >
        <div className="meter">
          <div style={{ width: `${((left ?? 0) / (1 << W.HEIGHT)) * 100}%` }} />
        </div>
        <p className="muted small">
          Each transaction uses one single use key. Key set #{session.epoch + 1} has {left ?? '…'} of {1 << W.HEIGHT}{' '}
          remaining. The last {W.RESERVE} are kept for rotation.
          {left !== null && left < W.ROTATE_BELOW
            ? ' Rotate now, before it runs out.'
            : ' Rotate any time, and always after a restore.'}
        </p>
        <button className="secondary" disabled={busy !== '' || !deployed || !left || !!syncError} onClick={doRotate}>
          {busy === 'rotate' ? 'Rotating' : 'Rotate key'}
        </button>
      </Card>

      <Card title="Activity">
        {acts.length === 0 ? (
          <p className="muted small">No transactions yet.</p>
        ) : (
          <ul className="acts">
            {acts.map((a) => (
              <li key={a.userOpHash}>
                <div>
                  <strong>{a.kind === 'rotate' ? 'Key rotation' : `Sent ${fmt(BigInt(a.value ?? 0))} APE`}</strong>
                  <span className="muted small">
                    {a.to ? `to ${short(a.to)} · ` : ''}
                    {new Date(a.time).toLocaleString()}
                  </span>
                </div>
                {a.txHash ? (
                  <a className={`pill ${a.status === 'success' ? 'ok' : 'bad'}`} href={`${EXPLORER}/tx/${a.txHash}`} target="_blank" rel="noreferrer">
                    {a.status === 'success' ? 'Confirmed' : 'Failed'}
                  </a>
                ) : (
                  <span className={`pill ${a.status === 'failed' ? 'bad' : ''}`}>
                    {a.status === 'failed' ? 'Replaced' : 'Pending'}
                  </span>
                )}
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}

function SendCard(props: {
  session: W.Session;
  balance: bigint | null;
  disabled: boolean;
  onBusy: (b: boolean) => void;
  onDone: () => void;
}) {
  const [to, setTo] = useState('');
  const [amount, setAmount] = useState('');
  const [review, setReview] = useState<W.Prepared | null>(null);
  const [quoting, setQuoting] = useState(false);
  const [status, setStatus] = useState<{ kind: 'error' | 'ok'; text: string; tx?: string } | null>(null);
  const [sending, setSending] = useState(false);

  let value: bigint | null = null;
  try {
    value = amount ? parseEther(amount) : null;
  } catch {
    value = null;
  }
  const self = to.toLowerCase() === props.session.address.toLowerCase();
  const err = !to
    ? ''
    : !isAddress(to)
      ? 'Not a valid address'
      : self
        ? 'That is your own address'
        : amount && (value === null || value <= 0n)
          ? 'Enter a valid amount'
          : value !== null && props.balance !== null && value > props.balance
            ? 'More than your balance'
            : '';
  const ready = !err && isAddress(to) && value !== null && value > 0n;

  // Build the exact operation up front so the review shows its real fee ceiling
  // and confirming signs precisely what was reviewed.
  async function startReview() {
    setQuoting(true);
    setStatus(null);
    try {
      setReview(await W.prepareSend(props.session, to as Address, value!));
    } catch (e) {
      setStatus({ kind: 'error', text: (e as Error).message.slice(0, 240) });
    } finally {
      setQuoting(false);
    }
  }

  async function confirmSend() {
    setSending(true);
    props.onBusy(true);
    setStatus(null);
    try {
      const tx = await W.send(review!, to as Address, value!);
      setStatus({ kind: 'ok', text: 'Sent', tx });
      setTo('');
      setAmount('');
      setReview(null);
    } catch (e) {
      setStatus({ kind: 'error', text: (e as Error).message.slice(0, 240) });
    } finally {
      setSending(false);
      props.onBusy(false);
      props.onDone();
    }
  }

  return (
    <Card title="Send APE">
      {!review ? (
        <form onSubmit={(e) => (e.preventDefault(), ready && startReview())}>
          <label>
            Recipient
            <input placeholder="0x…" spellCheck={false} autoComplete="off" value={to} onChange={(e) => setTo(e.target.value.trim())} />
          </label>
          <label>
            Amount
            <input inputMode="decimal" placeholder="0.0" value={amount} onChange={(e) => setAmount(e.target.value.trim())} />
          </label>
          {err && <p className="error">{err}</p>}
          <button type="submit" disabled={!ready || props.disabled || quoting}>
            {quoting ? 'Preparing' : 'Review'}
          </button>
        </form>
      ) : (
        <div className="review">
          <dl>
            <dt>To</dt>
            <dd>
              <code>{to}</code>
            </dd>
            <dt>Amount</dt>
            <dd>{amount} APE</dd>
            <dt>Network fee</dt>
            <dd>Up to {fmt(review.maxFee)} APE, unused part is refunded</dd>
          </dl>
          <div className="row">
            <button className="secondary" disabled={sending} onClick={() => setReview(null)}>
              Edit
            </button>
            <button disabled={sending} onClick={confirmSend}>
              {sending ? 'Signing and sending' : 'Confirm and send'}
            </button>
          </div>
        </div>
      )}
      {status && (
        <p className={status.kind === 'error' ? 'error' : 'success'}>
          {status.text}
          {status.tx && (
            <>
              {' · '}
              <a href={`${EXPLORER}/tx/${status.tx}`} target="_blank" rel="noreferrer">
                View on Apescan
              </a>
            </>
          )}
        </p>
      )}
    </Card>
  );
}
