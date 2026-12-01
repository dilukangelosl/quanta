import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { formatEther, getAddress, isAddress, parseEther, type Address } from 'viem';
import logo from '../../assets/icon-256.png';
import * as W from './wallet.ts';
import { CODE_LIFETIME_MS, LINK_CHARS, formatCode } from './pairing.ts';

/** How long the new device keeps listening for an approval. */
const LINK_LISTEN_MS = 30 * 60_000; // an answered link lives 15 minutes past its last offer

/** Our own messages as they are; anything from the network as a fixed string, never its text. */
/** Run a flow that opens a session; if the wallet locked meanwhile, wipe the result and fail. */
async function afterLock(fn: () => Promise<W.Session>) {
  const gen = W.lockCount();
  const s = await fn();
  if (W.lockCount() !== gen) throw (W.wipe(s), new W.WalletError('The wallet was locked. Unlock it and try again.'));
  return s;
}

const message = (e: unknown) => (e instanceof W.WalletError ? e.message : 'The network did not answer as expected. Try again shortly.');

const EXPLORER = 'https://apescan.io';
const IDLE_LOCK_MS = 15 * 60_000;

type View = 'loading' | 'welcome' | 'create' | 'restore' | 'link' | 'unlock' | 'home';

export default function App() {
  const [view, setView] = useState<View>('loading');
  const [session, setSession] = useState<W.Session | null>(null);
  const [status, setStatus] = useState<W.Status | null>(null);
  const [syncError, setSyncError] = useState('');
  const [persistent, setPersistent] = useState<boolean | null>(null);

  useEffect(() => {
    W.hasWallet().then((has) => setView(has ? 'unlock' : 'welcome'));
    W.persistStorage().then(setPersistent);
    // Into the back/forward cache: lock, even mid unlock when no session exists yet.
    const closed = (e: PageTransitionEvent) => void (e.persisted ? W.lock() : W.markClosed());
    // Back from the back/forward cache with a session still open: beat again.
    const shown = (e: PageTransitionEvent) => e.persisted && W.startHeartbeat();
    window.addEventListener('pagehide', closed);
    window.addEventListener('pageshow', shown);
    return () => (window.removeEventListener('pagehide', closed), window.removeEventListener('pageshow', shown));
  }, []);

  const enter = useCallback(async (s: W.Session) => {
    const gen = W.lockCount();
    let status: W.Status | null = null;
    let error = '';
    try {
      const r = await W.sync(s);
      s = r.session;
      status = r.status;
    } catch (e) {
      error = message(e);
    }
    // Locked while syncing: wipe only what came back; touch nothing else.
    if (W.lockCount() !== gen) return W.wipe(s);
    setStatus(status); // unknown after a failed sync, never a stale value
    setSyncError(error);
    setSession(s);
    setView('home');
  }, []);

  // Lock straight away, not inside a state updater React may run later.
  const live = useRef<W.Session | null>(null);
  useEffect(() => void (live.current = session), [session]);
  const lock = useCallback(() => {
    W.lock(live.current);
    live.current = null;
    setSession(null);
    setView('unlock');
  }, []);

  useEffect(() => {
    if (!session) return;
    // Wall clock, not a timer: timers pause while the device sleeps or the page
    // is frozen, and the wallet must still lock 15 minutes after last use.
    let last = Date.now();
    const touch = () => void (last = Date.now());
    const check = () => Date.now() - last > IDLE_LOCK_MS && lock();
    const hide = (e: PageTransitionEvent) => e.persisted && lock(); // never keep a session in the back/forward cache
    const t = setInterval(check, 5000);
    const active = ['pointerdown', 'keydown'] as const;
    const wake = ['visibilitychange', 'focus', 'pageshow'] as const;
    active.forEach((e) => window.addEventListener(e, touch));
    wake.forEach((e) => window.addEventListener(e, check));
    window.addEventListener('pagehide', hide);
    return () => {
      clearInterval(t);
      active.forEach((e) => window.removeEventListener(e, touch));
      wake.forEach((e) => window.removeEventListener(e, check));
      window.removeEventListener('pagehide', hide);
    };
  }, [session, lock]);

  const back = () => W.hasWallet().then((has) => setView(has ? 'unlock' : 'welcome'));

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
        {view === 'loading' && <p className="muted">Loading</p>}
        {view === 'welcome' && <Welcome go={setView} />}
        {view === 'create' && <Create onDone={enter} onBack={back} />}
        {view === 'restore' && <Restore onDone={enter} onBack={back} />}
        {view === 'link' && <LinkThisDevice onDone={enter} onBack={back} />}
        {view === 'unlock' && <Unlock onDone={enter} go={setView} />}
        {view === 'home' && session && (
          <Home
            session={session}
            status={status}
            syncError={syncError}
            setSession={setSession}
            onResync={() => enter(session)}
          />
        )}
      </main>
      <footer className="foot">
        {/* Every iOS browser runs on WebKit and has Safari's storage eviction. */}
        {((/Safari/.test(navigator.userAgent) && !/Chrome|Chromium|Edg|Firefox/.test(navigator.userAgent)) ||
          /iP(hone|ad|od)/.test(navigator.userAgent) ||
          (/Macintosh/.test(navigator.userAgent) && navigator.maxTouchPoints > 1)) &&
          !window.matchMedia('(display-mode: standalone)').matches && (
          <p className="warn small">
            Safari can delete a website's storage after a week without visits. On iPhone or iPad, add Quanta to your
            Home Screen and use it from there; on a Mac, use Chrome with the Quanta extension.
          </p>
        )}
        {persistent === false && (
          <p className="warn small">
            This browser may clear this wallet's storage. Install it (Add to Home Screen) or use the extension, and keep
            your recovery phrase safe.
          </p>
        )}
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

function Welcome({ go }: { go: (v: View) => void }) {
  return (
    <div className="hero">
      <img src={logo} alt="Quanta" width={96} height={96} />
      <h1>A wallet a quantum computer can't open.</h1>
      <p className="lede">
        Quanta signs with hash based keys instead of elliptic curves. There is no ECDSA anywhere in your account, so
        Shor's algorithm has nothing to attack.
      </p>
      <div className="stack">
        <button onClick={() => go('create')}>Create a new wallet</button>
        <button className="secondary" onClick={() => go('link')}>
          Link to a wallet on another device
        </button>
        <button className="secondary" onClick={() => go('restore')}>
          Restore with recovery phrase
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
        <p className="muted small">This runs entirely on this device and takes a few seconds.</p>
      </div>
    </Card>
  );
}

function PasswordFields({ onSubmit, cta }: { onSubmit: (pw: string) => void; cta: string }) {
  const [pw, setPw] = useState('');
  const [pw2, setPw2] = useState('');
  const err = pw.length > 0 && pw.length < 12 ? 'Use at least 12 characters' : pw2 && pw !== pw2 ? "Passwords don't match" : '';
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (!err && pw.length >= 12 && pw === pw2) onSubmit(pw);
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
      <p className="muted small">Encrypts this device's key. It never leaves this device.</p>
      {err && <p className="error">{err}</p>}
      <button type="submit" disabled={!!err || pw.length < 12 || pw !== pw2}>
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
  const [expected, setExpected] = useState<string | null>(null);
  useEffect(() => void W.walletId().then(setExpected), []);
  const correct = quiz.every((i) => answers[i]?.trim().toLowerCase() === words[i]);

  async function finish(pw: string) {
    setStep('busy');
    try {
      onDone(await afterLock(() => W.createWallet(words.join(' '), pw, expected)));
    } catch (e) {
      setError(message(e));
      setStep('password');
    }
  }

  if (step === 'busy') return <Generating label="Generating your recovery key and this device's key" />;

  return (
    <Card title={step === 'show' ? 'Your recovery phrase' : step === 'check' ? 'Check your backup' : 'Set a password'}>
      {step === 'show' && (
        <>
          <p className="muted">
            These 24 words recover your wallet if you lose every device. Write them on paper in order and keep them
            offline. After setup this app forgets them, so the paper is the only copy.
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
  const [expected, setExpected] = useState<string | null>(null);
  const [unactivated, setUnactivated] = useState<{ pw: string } | null>(null);
  const replacing = expected !== null;
  const valid = W.isValidMnemonic(phrase);
  useEffect(() => void W.walletId().then(setExpected), []);

  async function finish(pw: string, allowNew = false) {
    setBusy(true);
    setError('');
    try {
      onDone(await afterLock(() => W.restoreWallet(phrase, pw, expected, allowNew)));
    } catch (e) {
      setError(message(e));
      setUnactivated((e as { noAccount?: string }).noAccount ? { pw } : null);
      setBusy(false);
    }
  }

  if (busy) return <Generating label="Rebuilding your recovery key and checking the chain" />;

  return (
    <Card title="Restore with recovery phrase">
      {unactivated && (
        <div className="note">
          <p className="error">{error}</p>
          <div className="row">
            <button type="button" className="secondary" onClick={() => (setUnactivated(null), setError(''))}>
              Check the words again
            </button>
            <button type="button" onClick={() => finish(unactivated.pw, true)}>
              It is a wallet I never activated
            </button>
          </div>
        </div>
      )}
      {replacing && <p className="warn">This replaces the wallet stored on this device.</p>}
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
        <strong>Restoring removes every other device from the account</strong> and replaces your recovery key (the
        same 24 words keep working). Use it when your devices are lost or stolen. To add a device you still have, use{' '}
        <strong>Link to a wallet on another device</strong> instead.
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

/** New device side of linking. */
function LinkThisDevice({ onDone, onBack }: { onDone: (s: W.Session) => void; onBack: () => void }) {
  const [step, setStep] = useState<'password' | 'busy' | 'code' | 'confirm' | 'expired'>('password');
  const [pw, setPw] = useState('');
  const [device, setDevice] = useState<W.NewDevice | null>(null);
  const [link, setLink] = useState<{ code: string; id: string; secret: string; at: number } | null>(null);
  const [expected, setExpected] = useState<string | null>(null);
  useEffect(() => void W.walletId().then(setExpected), []);
  const [typed, setTyped] = useState('');
  const [offer, setOffer] = useState<W.LinkOffer | null>(null);
  const [seen, setSeen] = useState<W.LinkOffer[]>([]);
  const [error, setError] = useState('');

  async function start(password: string) {
    setPw(password);
    setStep('busy');
    try {
      const d = await W.newDevice();
      setLink({ ...(await W.requestLink(d)), at: Date.now() });
      setDevice(d);
      setStep('code');
    } catch (e) {
      setError(message(e));
      setStep('password');
    }
  }

  async function newCode() {
    setError('');
    setStep('busy');
    try {
      // A fresh key too: an approval of the old code may already have used this one.
      const d = await W.newDevice();
      setLink({ ...(await W.requestLink(d)), at: Date.now() });
      setDevice(d);
      // Nothing from the old code may carry over.
      setOffer(null);
      setSeen([]);
      setTyped('');
      setStep('code');
    } catch (e) {
      setError(message(e));
      setStep('expired');
    }
  }

  useEffect(() => {
    if ((step !== 'code' && step !== 'confirm' && step !== 'expired') || !link || !device) return;
    const t = setInterval(async () => {
      // Stop showing the code well before the mailbox forgets it, but keep
      // listening until it does: an approval may already be under way. (The
      // confirm step, once reached, does not expire.)
      if (step === 'code' && Date.now() - link.at > CODE_LIFETIME_MS) return setStep('expired');
      if (step === 'expired' && Date.now() - link.at > LINK_LISTEN_MS) return;
      try {
        const offers = await W.pollLink(link.id, device, link.secret);
        // Keep what we saw: the mailbox expires, our confirmation should not.
        if (offers.length) setSeen((old) => [...old, ...offers.filter((o) => !old.some((x) => JSON.stringify(x) === JSON.stringify(o)))]);
        if (offers.length && step !== 'confirm') setStep('confirm');
      } catch (e) {
        if (step === 'expired') return;
        setError(message(e));
        setStep('expired');
      }
    }, 3000);
    return () => clearInterval(t);
  }, [step, link, device]);

  async function confirm(e: FormEvent) {
    e.preventDefault();
    setError('');
    try {
      const fresh = await W.pollLink(link!.id, device!, link!.secret).catch(() => [] as W.LinkOffer[]);
      setOffer(await W.checkLink(device!, link!.secret, fresh.length ? fresh : seen, typed));
    } catch (err) {
      setError(message(err));
    }
  }

  async function save() {
    try {
      onDone(await afterLock(() => W.saveLink(device!, offer!, pw, expected)));
    } catch (err) {
      setError(message(err));
    }
  }

  if (step === 'busy') return <Generating label="Generating this device's key" />;
  return (
    <Card title="Link this device">
      {step === 'password' && (
        <>
          <p className="muted">
            This device gets its own key. Your other device approves it, and your recovery phrase never has to be typed
            here.
          </p>
          {error && <p className="error">{error}</p>}
          <PasswordFields onSubmit={start} cta="Continue" />
          <button className="link" onClick={onBack}>
            Back
          </button>
        </>
      )}
      {step === 'expired' && (
        <>
          {error ? <p className="error">{error}</p> : <p className="muted">This code expired. Get a new one and enter it on your other device.</p>}
          <button onClick={newCode}>Get a new code</button>
        </>
      )}
      {step === 'code' && link && (
        <>
          <p className="muted">On a device that already has your wallet, open Devices, choose Approve a device and enter:</p>
          <p className="code">{formatCode(link.code)}</p>
          <p className="muted small">Your other device will show six words. They must be exactly:</p>
          <p className="code small-code">{device && W.deviceFingerprint(device, link.secret)}</p>
          <p className="muted small">
            Only type this into your own Quanta wallet. Nobody from Quanta will ever ask you for it. It expires in 10
            minutes.
          </p>
        </>
      )}
      {step === 'confirm' && offer && (
        <div className="note">
          <strong>This device will join account</strong>
          <p className="code small-code">{getAddress(offer.address)}</p>
          Check this is your wallet's address, the one your other device shows on its Home screen and you receive funds
          at. Compare the whole address, middle included: a look alike can match the start and end. If it is not yours,
          stop: someone else answered your code.
          {error && <p className="error">{error}</p>}
          <div className="row">
            <button type="button" className="secondary" onClick={onBack}>
              It differs
            </button>
            <button type="button" onClick={save}>
              Same address, finish
            </button>
          </div>
        </div>
      )}
      {step === 'confirm' && !offer && (
        <form onSubmit={confirm}>
          <p className="muted">Your other device now shows a 12 character code. Type it here to finish.</p>
          <label>
            Confirmation code
            <input autoComplete="off" spellCheck={false} value={typed} onChange={(e) => setTyped(e.target.value)} autoFocus />
          </label>
          {error && <p className="error">{error}</p>}
          <div className="row">
            <button type="button" className="secondary" onClick={onBack}>
              Start over
            </button>
            <button type="submit" disabled={typed.replace(/[\s-]/g, '').length !== 12}>
              Finish linking
            </button>
          </div>
        </form>
      )}
    </Card>
  );
}

function Unlock({ onDone, go }: { onDone: (s: W.Session) => void; go: (v: View) => void }) {
  const [pw, setPw] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      onDone(await afterLock(() => W.unlock(pw)));
    } catch (err) {
      setError(message(err));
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
      <button className="link" onClick={() => go('restore')}>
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
const LABEL: Record<W.Activity['kind'], string> = {
  send: 'Sent',
  rotate: 'Key rotation',
  setup: 'Device setup',
  link: 'Linked a device',
  remove: 'Removed a device',
};

function Home(props: {
  session: W.Session;
  status: W.Status | null;
  syncError: string;
  setSession: (s: W.Session) => void;
  onResync: () => void;
}) {
  const { session, status, syncError } = props;
  const [bal, setBal] = useState<bigint | null>(null);
  const [dep, setDep] = useState(0n);
  const [acts, setActs] = useState<W.Activity[]>([]);
  const [devs, setDevs] = useState<W.Device[]>([]);
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState('');
  const [left, setLeft] = useState<number | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const active = status === 'active' && !syncError;

  const [devUnverified, setDevUnverified] = useState(false);
  const [setupPw, setSetupPw] = useState('');
  const refresh = useCallback(async () => {
    const [b, d] = await Promise.all([
      W.balance(session.address).catch(() => null),
      W.devices(session.address).catch(() => null),
    ]);
    if (b !== null) (setBal(b.native), setDep(b.deposit));
    if (d !== null) setDevs(d);
    setDevUnverified(d === null);
    await W.reconcile(session).catch(() => {});
    setActs(await W.activity());
    setLeft(await W.remaining(session));
    setNow(Date.now());
  }, [session]);

  useEffect(() => {
    void refresh(); // first poll now, then every 8 seconds
    const t = setInterval(refresh, 8000);
    return () => clearInterval(t);
  }, [refresh]);

  async function run(label: string, fn: () => Promise<void>) {
    setBusy(label);
    try {
      await fn();
    } catch (e) {
      alert(message(e));
    } finally {
      setBusy('');
      refresh();
    }
  }

  async function copy() {
    await navigator.clipboard.writeText(session.address);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  return (
    <div className="home">
      {syncError && (
        <div className="note">
          <strong>Could not verify your account.</strong> {syncError} Sending is paused until this clears.{' '}
          <button className="link" onClick={props.onResync}>
            Try again
          </button>
        </div>
      )}
      {status === 'pending' && !syncError && (
        <div className="note">
          <strong>This device is linked and waiting.</strong> New devices can sign 24 hours after they were approved,
          so a device approved by mistake can be removed first. Until then, use your other device.
        </div>
      )}
      {devUnverified && (
        <div className="note">
          <strong>Could not verify this account's devices.</strong> One of the two network providers did not answer, so a
          newly added device might not be shown. Check again before trusting the device list.
        </div>
      )}
      {devs.some((d) => d.activeAfter * 1000 > now && d.slot !== session.slot) && (
        <div className="note">
          <strong>A new device was added to this account.</strong> It can sign from{' '}
          {new Date(Math.max(...devs.map((d) => d.activeAfter)) * 1000).toLocaleString()}. Keep it only if it is a device
          you are holding and set up yourself. If a website, message or person gave you the code you approved, it is an
          attack: remove it under Devices now.
        </div>
      )}
      {status === 'superseded' && !syncError && (
        <div className="note">
          <strong>Another restore of this wallet finished first.</strong> This device was not registered. Restore again
          here with your recovery phrase, or link this device from the one that finished.
        </div>
      )}
      {status === 'removed' && !syncError && (
        <div className="note">
          <strong>This device is no longer on the account.</strong> It was removed, or setup never finished. Link it again
          from another device, or restore with your recovery phrase.
        </div>
      )}

      <Card>
        <p className="muted small">Balance</p>
        <p className="balance">
          {bal === null ? '…' : fmt(bal)} <span>APE</span>
        </p>
        {dep > 0n && <p className="muted small">Plus {fmt(dep)} APE held for network fees</p>}
        <button className="address" onClick={copy} title="Copy address">
          <code>{session.address}</code>
          <span>{copied ? 'Copied' : 'Copy'}</span>
        </button>
      </Card>

      {status === 'setup' && session.setup && (
        <Card title={session.setup.restore ? 'Finish restoring' : 'Activate this device'}>
          <p className="muted small">
            {session.setup.restore
              ? `One transaction signed with your recovery phrase registers this device, replaces the recovery key${
                  ' and removes every other device'
                }.`
              : 'Send APE to the address above, then activate. One transaction deploys your account and registers this device. A new account costs roughly 0.2 APE in fees.'}{' '}
            After that this app forgets your recovery phrase.
          </p>
          <label>
            Password
            <input type="password" autoComplete="current-password" value={setupPw} onChange={(e) => setSetupPw(e.target.value)} />
          </label>
          <button
            disabled={!!busy || !setupPw || (!bal && !session.setup.restore)}
            onClick={() =>
              run('setup', async () => {
                // The phrase is decrypted only now, for these signatures.
                const pw = setupPw;
                setSetupPw('');
                props.setSession(await W.finishSetup(session, pw));
                props.onResync();
              })
            }
          >
            {busy === 'setup' ? 'Activating' : session.setup.restore ? 'Finish restore' : 'Activate'}
          </button>
          {(window as { ethereum?: unknown }).ethereum !== undefined && (
            <>
              <p className="muted small">
                Or pay the fees from another wallet in this browser (MetaMask or similar). It funds and runs each step in
                one transaction, so nothing sits in this account for a lost device to take, and it does not depend on the
                free reset.
              </p>
              <button
                className="secondary"
                disabled={!!busy || !setupPw}
                onClick={() =>
                  run('setup', async () => {
                    const pw = setupPw;
                    setSetupPw('');
                    const eth = (window as unknown as { ethereum: import('viem').EIP1193Provider }).ethereum;
                    props.setSession(await W.finishSetup(session, pw, eth));
                    props.onResync();
                  })
                }
              >
                Pay from another wallet
              </button>
            </>
          )}
        </Card>
      )}

      {active && (
        <SendCard
          session={session}
          balance={bal}
          disabled={!!busy || left === null || left <= W.RESERVE}
          onBusy={(b) => setBusy(b ? 'send' : '')}
          onDone={refresh}
        />
      )}

      {active && (
        <DevicesCard
          session={session}
          devices={devs}
          now={now}
          busy={busy}
          onBusy={(b) => setBusy(b ? 'link' : '')}
          onDone={refresh}
        />
      )}

      {active && (
        <Card
          title="Key health"
          aside={left !== null && <span className={`pill ${left < W.ROTATE_BELOW ? 'bad' : 'ok'}`}>{left} left</span>}
        >
          <div className="meter">
            <div style={{ width: `${((left ?? 0) / (1 << W.HEIGHT)) * 100}%` }} />
          </div>
          <p className="muted small">
            Each transaction uses one single use key. This device's key set #{session.epoch + 1} has {left ?? '…'} of{' '}
            {1 << W.HEIGHT} remaining. The last {W.RESERVE} are kept for rotation.
            {left !== null && left < W.ROTATE_BELOW ? ' Rotate now, before it runs out.' : ''}
          </p>
          <button
            className="secondary"
            disabled={!!busy || !left}
            onClick={() =>
              confirm('Generate a fresh key set for this device? This costs a small network fee.') &&
              run('rotate', async () => props.setSession(await W.rotate(session)))
            }
          >
            {busy === 'rotate' ? 'Rotating' : 'Rotate key'}
          </button>
        </Card>
      )}

      <Card title="Activity">
        {acts.length === 0 ? (
          <p className="muted small">No transactions yet.</p>
        ) : (
          <ul className="acts">
            {acts.map((a) => (
              <li key={a.userOpHash}>
                <div>
                  <strong>{a.kind === 'send' ? `Sent ${fmt(BigInt(a.value ?? 0))} APE` : LABEL[a.kind]}</strong>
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
                    {a.status === 'failed'
                      ? 'Replaced'
                      : a.status === 'unknown'
                        ? 'Unconfirmed, check Apescan'
                        : a.status === 'refused'
                          ? 'Not sent'
                          : 'Pending'}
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

function DevicesCard(props: {
  session: W.Session;
  devices: W.Device[];
  now: number;
  busy: string;
  onBusy: (b: boolean) => void;
  onDone: () => void;
}) {
  const [code, setCode] = useState('');
  const [password, setPassword] = useState('');
  const [removing, setRemoving] = useState<number | null>(null);
  const [working, setWorking] = useState(false);
  const [confirmCode, setConfirmCode] = useState('');
  const [pending, setPending] = useState<W.PendingLink | null>(null);
  const [error, setError] = useState('');

  async function act(fn: () => Promise<void>) {
    setWorking(true);
    setError('');
    props.onBusy(true);
    try {
      await W.verifyPassword(props.session, password);
      await fn();
      setPassword('');
    } catch (err) {
      setError(message(err));
    } finally {
      setWorking(false);
      props.onBusy(false);
      props.onDone();
    }
  }

  const link = (e: FormEvent) => {
    e.preventDefault();
    act(async () => {
      setPending(await W.fetchLink(code));
      setCode('');
    });
  };

  // Only after the user confirmed the six words match the new device.
  async function approve() {
    setWorking(true);
    setError('');
    props.onBusy(true);
    try {
      setConfirmCode(await W.approveLink(props.session, pending!));
      setPending(null);
    } catch (err) {
      setError(message(err));
    } finally {
      setWorking(false);
      props.onBusy(false);
      props.onDone();
    }
  }

  const remove = (e: FormEvent) => {
    e.preventDefault();
    act(async () => {
      await W.removeDevice(props.session, removing!);
      setRemoving(null);
    });
  };

  const passwordField = (
    <label>
      Your password
      <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
    </label>
  );

  return (
    <Card title="Devices">
      <ul className="acts">
        {props.devices.map((d) => (
          <li key={d.slot}>
            <div>
              <strong>
                {d.slot === 0 ? 'Recovery phrase' : d.slot === props.session.slot ? 'This device' : `Device ${d.slot}`}
              </strong>
              <span className="muted small">
                {d.slot === 0
                  ? 'Only for restoring, kept on paper'
                  : d.activeAfter * 1000 > props.now
                    ? `Waiting, can sign from ${new Date(d.activeAfter * 1000).toLocaleString()}`
                    : `${d.nextLeaf} signatures used`}
              </span>
            </div>
            {d.slot !== 0 && d.slot !== props.session.slot && (
              <button className="ghost" disabled={!!props.busy} onClick={() => (setRemoving(d.slot), setError(''))}>
                Remove
              </button>
            )}
          </li>
        ))}
      </ul>
      {removing !== null ? (
        <form onSubmit={remove}>
          <p className="muted small">Device {removing} will no longer be able to sign. Enter your password to confirm.</p>
          {passwordField}
          {error && <p className="error">{error}</p>}
          <div className="row">
            <button type="button" className="secondary" onClick={() => setRemoving(null)}>
              Cancel
            </button>
            <button type="submit" disabled={working || !password}>
              {working ? 'Removing' : 'Remove device'}
            </button>
          </div>
        </form>
      ) : pending ? (
        <div className="note">
          <strong>Check the new device shows exactly these six words:</strong>
          <p className="code small-code">{pending.fingerprint}</p>
          If any word differs, someone else's device is answering this code. Cancel and start again.
          {error && <p className="error">{error}</p>}
          <div className="row">
            <button type="button" className="secondary" disabled={working} onClick={() => (setPending(null), setError(''))}>
              They differ
            </button>
            <button type="button" disabled={working} onClick={approve}>
              {working ? 'Approving' : 'They match, approve'}
            </button>
          </div>
        </div>
      ) : confirmCode ? (
        <div className="note">
          <strong>Device approved.</strong> Type this code on the new device to finish:
          <p className="code">{formatCode(confirmCode)}</p>
          The new device will then show this account address; check it matches:
          <p className="code small-code">{props.session.address}</p>
          <button className="link" onClick={() => setConfirmCode('')}>
            Done
          </button>
        </div>
      ) : (
        <form onSubmit={link}>
          <div className="note">
            <strong>Only approve a device you are holding right now.</strong> An approved device can spend everything in
            this account. Never enter a code someone sent you or a website showed you.
          </div>
          <label>
            Approve a device
            <input
              placeholder="20 character code from the new device"
              autoComplete="off"
              spellCheck={false}
              value={code}
              onChange={(e) => setCode(e.target.value)}
            />
          </label>
          {passwordField}
          {error && <p className="error">{error}</p>}
          <button
            type="submit"
            className="secondary"
            disabled={working || !!props.busy || code.replace(/[\s-]/g, '').length !== LINK_CHARS || !password}
          >
            {working ? 'Approving' : 'Approve device'}
          </button>
        </form>
      )}
    </Card>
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
  const [password, setPassword] = useState('');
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
      setStatus({ kind: 'error', text: message(e).slice(0, 240) });
    } finally {
      setQuoting(false);
    }
  }

  async function confirmSend() {
    setSending(true);
    props.onBusy(true);
    setStatus(null);
    try {
      await W.verifyPassword(props.session, password);
      const tx = await W.send(review!, to as Address, value!);
      setStatus({ kind: 'ok', text: 'Sent', tx });
      setTo('');
      setAmount('');
      setPassword('');
      setReview(null);
    } catch (e) {
      setStatus({ kind: 'error', text: message(e).slice(0, 240) });
      // Never offer to resubmit the same operation; review again from scratch.
      if ((e as Error).message !== 'Wrong password') setReview(null);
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
          <label>
            Your password
            <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </label>
          <div className="row">
            <button className="secondary" disabled={sending} onClick={() => setReview(null)}>
              Edit
            </button>
            <button disabled={sending || !password} onClick={confirmSend}>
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
