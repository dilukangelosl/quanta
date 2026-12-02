import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type FormEvent, type ReactNode } from 'react';
import { formatEther, getAddress, isAddress, keccak256, parseEther, type Address, type Hex } from 'viem';
import logo from '../../assets/icon-256.png';
import * as W from './wallet.ts';
import { CHAINS } from './chains.ts';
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

const EXPLORER = W.NET.explorer;
const SYM = W.NET.symbol;
const IDLE_LOCK_MS = 15 * 60_000;

type View = 'loading' | 'welcome' | 'create' | 'restore' | 'link' | 'unlock' | 'home';

export default function App() {
  const [view, setView] = useState<View>('loading');
  const [session, setSession] = useState<W.Session | null>(null);
  const [status, setStatus] = useState<W.Status | null>(null);
  const [syncError, setSyncError] = useState('');
  const [persistent, setPersistent] = useState<boolean | null>(null);
  const [picker, setPicker] = useState(false);

  useEffect(() => {
    W.hasWallet().then((has) => setView(has ? 'unlock' : 'welcome'));
    W.persistStorage().then(setPersistent);
    // Into the back/forward cache: lock, even mid unlock when no session exists yet.
    const closed = (e: PageTransitionEvent) => void (e.persisted ? W.lock() : W.markClosed());
    // A page always comes back from that cache locked, so no heartbeat restarts here.
    window.addEventListener('pagehide', closed);
    return () => window.removeEventListener('pagehide', closed);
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
  useLayoutEffect(() => void (live.current = session), [session]); // before paint, so a lock never misses it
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
        <div className="row-tight">
          {!session && (
            <button className="chain" onClick={() => setPicker(true)}>
              {W.NET.name}
            </button>
          )}
          {session && (
            <button className="ghost" onClick={lock}>
              Lock
            </button>
          )}
        </div>
        <ChainPicker open={picker} onClose={() => setPicker(false)} />
      </header>
      <main>
        {view === 'loading' && <p className="muted">Loading</p>}
        {view === 'welcome' && <Welcome go={setView} onDone={enter} />}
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
        Unaudited software on mainnet. Keep only small amounts here.{' '}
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

function Welcome({ go, onDone }: { go: (v: View) => void; onDone: (s: W.Session) => void }) {
  const [elsewhere, setElsewhere] = useState<Awaited<ReturnType<typeof W.walletElsewhere>>>(null);
  const [quick, setQuick] = useState(false);
  const [pw, setPw] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => {
    void W.walletElsewhere().then(async (e) => {
      setElsewhere(e);
      if (e) setQuick(await W.canAddWithPassword(e.address));
    });
  }, []);
  async function addQuick(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      const expected = await W.walletId();
      onDone(await afterLock(() => W.addWithPassword(pw, expected)));
    } catch (err) {
      setError(message(err));
      setBusy(false);
    }
  }
  if (busy) return <Generating label={`Adding your wallet on ${W.NET.name}`} />;
  if (elsewhere)
    return (
      <Card title={`Add your wallet on ${W.NET.name}`}>
        <div className="who">
          <Avatar address={elsewhere.address} size={48} />
          <span>
            <strong>Your wallet on {elsewhere.chain.name}</strong>
            <code className="muted small">{elsewhere.address}</code>
          </span>
        </div>
        <p className="muted">
          It has the same address here, but each chain keeps its own list of devices, so {W.NET.name} needs its own
          setup.{' '}
          {quick
            ? 'Your phrase is still sealed on this device from setup, so your password is enough.'
            : `Enter your recovery phrase once, or link this browser from a device already set up on ${W.NET.name}.`}
          Nothing changes on {elsewhere.chain.name}.
        </p>
        {quick && (
          <form onSubmit={addQuick}>
            <label>
              Your password
              <input type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} autoFocus />
            </label>
            {error && <p className="error">{error}</p>}
            <button type="submit" disabled={!pw}>
              Add with password
            </button>
          </form>
        )}
        <div className="stack">
          <button className={quick ? 'secondary' : ''} onClick={() => go('restore')}>
            Set up with recovery phrase
          </button>
          <button className="secondary" onClick={() => go('link')}>
            Link from another device
          </button>
          <button className="secondary" onClick={() => W.switchChain(elsewhere.chain.id)}>
            Back to {elsewhere.chain.name}
          </button>
        </div>
      </Card>
    );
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
            offline. This device keeps them sealed with your password only until your wallet is on every network Quanta supports, for a week at most, so you can add it there with your password; after that the paper is the only copy.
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
  // Small amounts (ETH fees, say) keep their first digits instead of rounding to 0.
  const frac = d.slice(0, i === '0' ? Math.max(4, d.search(/[1-9]/) + 3) : 4).replace(/0+$/, '');
  return Number(i).toLocaleString() + (frac ? '.' + frac : '');
};
const LABEL: Record<W.Activity['kind'], string> = {
  send: 'Sent',
  rotate: 'Key rotation',
  setup: 'Device setup',
  link: 'Linked a device',
  remove: 'Removed a device',
};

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

/** Every address gets its own colours and emoji, worked out from its hash: a
 *  look-alike address an attacker planted shows a different face. */
const FACES = ['🦊', '🐙', '🦉', '🐳', '🦄', '🐝', '🦋', '🐢', '🦁', '🐧', '🐸', '🦜', '🐼', '🦩', '🐯', '🐬', '🌵', '🍄', '🌻', '🪐', '⚡', '🔮', '🍉', '🧊'];
function face(address: string) {
  const h = keccak256(address.toLowerCase() as Hex);
  const hue = parseInt(h.slice(2, 6), 16) % 360;
  const hue2 = (hue + 30 + (parseInt(h.slice(6, 8), 16) % 90)) % 360;
  return { hue, hue2, emoji: FACES[parseInt(h.slice(8, 10), 16) % FACES.length] };
}

function Avatar({ address, size = 40 }: { address: string; size?: number }) {
  const f = useMemo(() => face(address), [address]);
  return (
    <span
      className="avatar"
      aria-hidden
      style={{
        width: size,
        height: size,
        fontSize: size * 0.5,
        background: `linear-gradient(140deg, hsl(${f.hue} 80% 64%), hsl(${f.hue2} 72% 48%))`,
      }}
    >
      {f.emoji}
    </span>
  );
}

const ICONS = {
  send: 'M12 19V5m0 0-6 6m6-6 6 6',
  receive: 'M12 5v14m0 0-6-6m6 6 6-6',
  contacts: 'M16 19v-1.5a3.5 3.5 0 0 0-3.5-3.5h-5A3.5 3.5 0 0 0 4 17.5V19M10 10.5a3 3 0 1 0 0-6 3 3 0 0 0 0 6M20 19v-1.5a3.5 3.5 0 0 0-2.5-3.35M15.5 4.6a3 3 0 0 1 0 5.8',
  settings: 'M4 7h10m4 0h2M4 17h4m4 0h8M16 5v4M10 15v4',
  key: 'M15 7a4 4 0 1 1-3.9 4.9L4 19v-3h3v-3h3l1.1-1.1A4 4 0 0 1 15 7',
  device: 'M8 3h8a1 1 0 0 1 1 1v16a1 1 0 0 1-1 1H8a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1m3 15h2',
  close: 'M6 6l12 12M18 6 6 18',
};
function Icon({ name }: { name: keyof typeof ICONS }) {
  return (
    <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      <path d={ICONS[name]} />
    </svg>
  );
}

/** A bottom sheet on the native dialog element: focus trap, Escape and backdrop for free. */
function Sheet(props: { open: boolean; title: string; onClose: () => void; busy?: boolean; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  const { open, busy, onClose } = props;
  useEffect(() => {
    const d = ref.current!;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);
  const close = () => !busy && onClose();
  return (
    <dialog
      ref={ref}
      className="sheet"
      aria-label={props.title}
      // A send in flight never loses its screen.
      onCancel={(e) => (e.preventDefault(), close())}
      onClick={(e) => e.target === ref.current && close()}
    >
      <div className="sheet-body">
        <div className="sheet-head">
          <h2>{props.title}</h2>
          <button className="ghost round" aria-label="Close" disabled={busy} onClick={close}>
            <Icon name="close" />
          </button>
        </div>
        {open && props.children}
      </div>
    </dialog>
  );
}

const STATUS: Record<W.Activity['status'], string> = {
  pending: 'Pending',
  success: 'Confirmed',
  failed: 'Replaced',
  unknown: `Unconfirmed, check ${W.NET.explorerName}`,
  refused: 'Not sent',
};

type SheetName = 'send' | 'receive' | 'contacts' | 'settings' | null;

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
  const [book, setBook] = useState<W.Contact[]>([]);
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState('');
  const [left, setLeft] = useState<number | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [sheet, setSheet] = useState<SheetName>(null);
  const [sendTo, setSendTo] = useState<W.Contact | null>(null);
  const [picker, setPicker] = useState(false);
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
    setBook(await W.contacts());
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

  const nameOf = (a?: string) => (a && book.find((c) => c.address.toLowerCase() === a.toLowerCase())?.name) || (a ? short(a) : '');
  const open = (s: SheetName, to: W.Contact | null = null) => (setSendTo(to), setSheet(s));
  const lowKeys = left !== null && left < W.ROTATE_BELOW;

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
          attack: remove it in Settings now.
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
      {active && lowKeys && (
        <div className="note">
          <strong>This device is running low on signatures.</strong> {left} left.{' '}
          <button className="link" onClick={() => open('settings')}>
            Rotate its key
          </button>
        </div>
      )}

      <section className="hero-card" style={{ '--hue': face(session.address).hue, '--hue2': face(session.address).hue2 } as CSSProperties}>
        <Avatar address={session.address} size={76} />
        <button className="address" onClick={copy} title={session.address}>
          <code>{short(session.address)}</code>
          <span>{copied ? 'Copied' : 'Copy'}</span>
        </button>
        <p className="balance">
          {bal === null ? '…' : fmt(bal)} <span>{SYM}</span>
        </p>
        {dep > 0n && <p className="muted small">and {fmt(dep)} {SYM} set aside for network fees</p>}
        <button className="chain" onClick={() => setPicker(true)}>
          {W.NET.name}
        </button>
      </section>

      {status === 'setup' && session.setup && (
        <Card title={session.setup.restore ? 'Finish restoring' : 'Activate this device'}>
          <p className="muted small">
            {session.setup.restore
              ? 'One transaction signed with your recovery phrase registers this device, replaces the recovery key and removes every other device.'
              : `Add ${SYM} to your address (tap Receive), then activate. One transaction deploys your account and registers this device. A new account costs ${W.NET.activateHint} in fees.`}{' '}
            After that the phrase stays sealed with your password only until this wallet is on every network, for a week at most.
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

      <nav className="actions" aria-label="Wallet actions">
        <button className="action" disabled={!active || !!busy || left === null || left <= W.RESERVE} onClick={() => open('send')}>
          <span>
            <Icon name="send" />
          </span>
          Send
        </button>
        <button className="action" onClick={() => open('receive')}>
          <span>
            <Icon name="receive" />
          </span>
          Receive
        </button>
        <button className="action" onClick={() => open('contacts')}>
          <span>
            <Icon name="contacts" />
          </span>
          Contacts
        </button>
        <button className="action" disabled={!active} onClick={() => open('settings')}>
          <span>
            <Icon name="settings" />
          </span>
          Settings
        </button>
      </nav>

      <section className="feed">
        <h2>Activity</h2>
        {acts.length === 0 ? (
          <p className="muted small">Nothing yet. Tap Receive to add {SYM}, then send it to anyone.</p>
        ) : (
          <ul>
            {acts.map((a) => (
              <li key={a.userOpHash}>
                {a.kind === 'send' && a.to ? <Avatar address={a.to} size={40} /> : (
                  <span className="glyph">
                    <Icon name={a.kind === 'link' || a.kind === 'remove' ? 'device' : 'key'} />
                  </span>
                )}
                <div className="what">
                  <strong>{a.kind === 'send' ? `To ${nameOf(a.to)}` : LABEL[a.kind]}</strong>
                  <span className={`muted small ${a.status === 'failed' || a.status === 'refused' || a.status === 'unknown' ? 'flag' : ''}`}>
                    {a.txHash ? (
                      <a href={`${EXPLORER}/tx/${a.txHash}`} target="_blank" rel="noreferrer">
                        {STATUS[a.status]}
                      </a>
                    ) : (
                      STATUS[a.status]
                    )}{' '}
                    · {new Date(a.time).toLocaleDateString(undefined, { month: 'short', day: 'numeric' })}
                  </span>
                </div>
                {a.kind === 'send' && <span className="amt">−{fmt(BigInt(a.value ?? 0))}</span>}
              </li>
            ))}
          </ul>
        )}
      </section>

      <Sheet open={sheet === 'send'} title={`Send ${SYM}`} busy={busy === 'send'} onClose={() => setSheet(null)}>
        <SendSheet
          session={session}
          balance={bal}
          contacts={book}
          recent={[...new Set(acts.filter((a) => a.kind === 'send' && a.to).map((a) => getAddress(a.to!)))]}
          preset={sendTo}
          onBusy={(b) => setBusy(b ? 'send' : '')}
          onDone={refresh}
          onClose={() => setSheet(null)}
        />
      </Sheet>
      <ChainPicker open={picker} onClose={() => setPicker(false)} />
      <Sheet open={sheet === 'receive'} title="Receive" onClose={() => setSheet(null)}>
        <ReceiveSheet address={session.address} legacy={!!session.legacy} />
      </Sheet>
      <Sheet open={sheet === 'contacts'} title="Contacts" onClose={() => setSheet(null)}>
        <ContactsSheet contacts={book} canSend={active} onChange={refresh} onSend={(c) => open('send', c)} />
      </Sheet>
      <Sheet open={sheet === 'settings'} title="Settings" busy={busy === 'link' || busy === 'rotate'} onClose={() => setSheet(null)}>
        <DevicesCard session={session} devices={devs} now={now} busy={busy} onBusy={(b) => setBusy(b ? 'link' : '')} onDone={refresh} />
        <Card title="Signatures" aside={left !== null && <span className={`pill ${lowKeys ? 'bad' : 'ok'}`}>{left} left</span>}>
          <div className="meter">
            <div style={{ width: `${((left ?? 0) / (1 << W.HEIGHT)) * 100}%` }} />
          </div>
          <p className="muted small">
            Every transaction uses up one single use key, the price of being safe against quantum computers. This
            device's key set #{session.epoch + 1} has {left ?? '…'} of {1 << W.HEIGHT} left; the last {W.RESERVE} are kept
            for rotating to a fresh set.
            {lowKeys ? ' Rotate now, before it runs out.' : ''}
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
      </Sheet>
    </div>
  );
}

function ReceiveSheet({ address, legacy }: { address: Address; legacy: boolean }) {
  const [copied, setCopied] = useState(false);
  const share = typeof navigator.share === 'function';
  return (
    <div className="receive">
      <Avatar address={address} size={64} />
      {/* Grouped in fours so it can be read out and checked against the sender's screen. */}
      <p className="addr-big">{address.slice(2).match(/.{1,4}/g)!.map((g, i) => <span key={i}>{i === 0 ? '0x' + g : g}</span>)}</p>
      <div className="row">
        <button
          onClick={async () => {
            await navigator.clipboard.writeText(address);
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          }}
        >
          {copied ? 'Copied' : 'Copy address'}
        </button>
        {share && (
          <button className="secondary" onClick={() => navigator.share({ text: address }).catch(() => {})}>
            Share
          </button>
        )}
      </div>
      <p className="muted small">
        Send only {SYM} and tokens on {W.NET.name} to this address.{' '}
        {legacy
          ? 'This wallet was made before Quanta supported more than one chain: use this address on ApeChain only.'
          : 'It is the same address on every chain Quanta supports, but each chain has to be set up separately.'}
      </p>
    </div>
  );
}

function ContactsSheet(props: { contacts: W.Contact[]; canSend: boolean; onChange: () => void; onSend: (c: W.Contact) => void }) {
  const [editing, setEditing] = useState<W.Contact | 'new' | null>(null);
  const [name, setName] = useState('');
  const [addr, setAddr] = useState('');
  const [error, setError] = useState('');

  const edit = (c: W.Contact | 'new') => {
    setEditing(c);
    setName(c === 'new' ? '' : c.name);
    setAddr(c === 'new' ? '' : c.address);
    setError('');
  };
  async function save(e: FormEvent) {
    e.preventDefault();
    try {
      await W.saveContact({ name, address: addr as Address }, editing === 'new' ? undefined : editing!.address);
      setEditing(null);
      props.onChange();
    } catch (err) {
      setError(message(err));
    }
  }

  if (editing)
    return (
      <form onSubmit={save}>
        {isAddress(addr) && <Avatar address={addr} size={56} />}
        <label>
          Name
          <input value={name} maxLength={40} autoFocus onChange={(e) => setName(e.target.value)} />
        </label>
        <label>
          Address
          <input placeholder="0x…" spellCheck={false} autoComplete="off" value={addr} onChange={(e) => setAddr(e.target.value.trim())} />
        </label>
        {error && <p className="error">{error}</p>}
        <div className="row">
          {editing !== 'new' ? (
            <button
              type="button"
              className="secondary danger"
              onClick={async () => {
                if (!confirm(`Delete ${editing.name}?`)) return;
                await W.deleteContact(editing.address);
                setEditing(null);
                props.onChange();
              }}
            >
              Delete
            </button>
          ) : (
            <button type="button" className="secondary" onClick={() => setEditing(null)}>
              Cancel
            </button>
          )}
          <button type="submit" disabled={!name.trim() || !isAddress(addr)}>
            Save
          </button>
        </div>
      </form>
    );

  return (
    <div>
      {props.contacts.length === 0 ? (
        <p className="muted small">Save the people you pay, so you pick a name instead of pasting an address.</p>
      ) : (
        <ul className="people">
          {props.contacts.map((c) => (
            <li key={c.address}>
              <button className="person" onClick={() => edit(c)}>
                <Avatar address={c.address} />
                <span>
                  <strong>{c.name}</strong>
                  <span className="muted small">{short(c.address)}</span>
                </span>
              </button>
              {props.canSend && (
                <button className="secondary small-btn" onClick={() => props.onSend(c)}>
                  Send
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      <button onClick={() => edit('new')}>Add contact</button>
    </div>
  );
}

function SendSheet(props: {
  session: W.Session;
  balance: bigint | null;
  contacts: W.Contact[];
  recent: Address[];
  preset: W.Contact | null;
  onBusy: (b: boolean) => void;
  onDone: () => void;
  onClose: () => void;
}) {
  const [to, setTo] = useState<string>(props.preset?.address ?? '');
  const [picked, setPicked] = useState(!!props.preset);
  const [amount, setAmount] = useState('');
  const [review, setReview] = useState<W.Prepared | null>(null);
  const [quoting, setQuoting] = useState(false);
  const [password, setPassword] = useState('');
  const [status, setStatus] = useState<{ kind: 'error' | 'ok'; text: string; tx?: string } | null>(null);
  const [sending, setSending] = useState(false);
  const [saveName, setSaveName] = useState('');
  const [saved, setSaved] = useState(false);

  let value: bigint | null = null;
  try {
    value = amount ? parseEther(amount) : null;
  } catch {
    value = null;
  }
  const valid = isAddress(to);
  const contact = valid ? props.contacts.find((c) => c.address.toLowerCase() === to.toLowerCase()) : undefined;
  const self = to.toLowerCase() === props.session.address.toLowerCase();
  // Address poisoning: same start and end as someone saved, different middle.
  const lookalike =
    valid && !contact
      ? props.contacts.find((c) => {
          const [x, y] = [c.address.toLowerCase(), to.toLowerCase()];
          return x !== y && x.slice(0, 6) === y.slice(0, 6) && x.slice(-4) === y.slice(-4);
        })
      : undefined;
  const err = !to
    ? ''
    : !valid
      ? 'Not a valid address'
      : self
        ? 'That is your own address'
        : amount && (value === null || value <= 0n)
          ? 'Enter a valid amount'
          : value !== null && props.balance !== null && value > props.balance
            ? 'More than your balance'
            : '';
  const ready = !err && valid && value !== null && value > 0n;
  const q = to.toLowerCase();
  const matches = props.contacts.filter((c) => !q || c.name.toLowerCase().includes(q) || c.address.toLowerCase().includes(q));
  const recent = props.recent.filter((a) => !props.contacts.some((c) => c.address.toLowerCase() === a.toLowerCase())).slice(0, 5);

  // Build the exact operation up front so the review shows its real fee ceiling
  // and confirming signs precisely what was reviewed.
  async function startReview() {
    setQuoting(true);
    setStatus(null);
    try {
      setReview(await W.prepareSend(props.session, getAddress(to), value!));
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
      const tx = await W.send(review!, getAddress(to), value!);
      setStatus({ kind: 'ok', text: 'Sent', tx });
      setPassword('');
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

  const who = valid && (
    <div className="who">
      <Avatar address={to} size={48} />
      <span>
        <strong>{contact?.name ?? short(to)}</strong>
        <code className="muted small">{getAddress(to)}</code>
      </span>
    </div>
  );

  if (status?.kind === 'ok')
    return (
      <div className="done">
        <p className="success">
          {status.text}
          {' · '}
          <a href={`${EXPLORER}/tx/${status.tx}`} target="_blank" rel="noreferrer">
            View on {W.NET.explorerName}
          </a>
        </p>
        {who}
        {!contact && !saved && (
          <form
            className="row"
            onSubmit={async (e) => {
              e.preventDefault();
              await W.saveContact({ name: saveName, address: getAddress(to) }).then(() => (setSaved(true), props.onDone()), () => {});
            }}
          >
            <input aria-label="Contact name" placeholder="Save as contact" value={saveName} maxLength={40} onChange={(e) => setSaveName(e.target.value)} />
            <button type="submit" className="secondary" disabled={!saveName.trim()}>
              Save
            </button>
          </form>
        )}
        <button onClick={props.onClose}>Done</button>
      </div>
    );

  if (!picked)
    return (
      <form onSubmit={(e) => (e.preventDefault(), valid && !self && setPicked(true))}>
        <label>
          Recipient
          <input
            placeholder="Name or 0x address"
            spellCheck={false}
            autoComplete="off"
            autoFocus
            value={to}
            onChange={(e) => setTo(e.target.value.trim())}
          />
        </label>
        {valid && !self && (
          <>
            {lookalike && (
              <p className="error">
                This looks like {lookalike.name} but is a different address. Scammers plant look-alike addresses in your
                history; check every character.
              </p>
            )}
            <button type="submit" className="person wide">
              <Avatar address={to} />
              <span>
                <strong>{contact?.name ?? 'New address'}</strong>
                <span className="muted small">{short(to)}</span>
              </span>
            </button>
          </>
        )}
        {to && !valid && matches.length === 0 && <p className="error">Not a valid address</p>}
        {self && <p className="error">That is your own address</p>}
        {!valid && matches.length > 0 && (
          <ul className="people">
            {matches.map((c) => (
              <li key={c.address}>
                <button type="button" className="person" onClick={() => (setTo(c.address), setPicked(true))}>
                  <Avatar address={c.address} />
                  <span>
                    <strong>{c.name}</strong>
                    <span className="muted small">{short(c.address)}</span>
                  </span>
                </button>
              </li>
            ))}
          </ul>
        )}
        {!to && recent.length > 0 && (
          <>
            <p className="muted small">Recent</p>
            <ul className="people">
              {recent.map((a) => (
                <li key={a}>
                  <button type="button" className="person" onClick={() => (setTo(a), setPicked(true))}>
                    <Avatar address={a} />
                    <span>
                      <strong>{short(a)}</strong>
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </>
        )}
      </form>
    );

  return (
    <div>
      {who}
      {!review ? (
        <form onSubmit={(e) => (e.preventDefault(), ready && startReview())}>
          <label className="amount">
            Amount
            <input inputMode="decimal" placeholder="0" autoFocus value={amount} onChange={(e) => setAmount(e.target.value.trim())} />
          </label>
          <p className="muted small">{props.balance === null ? '' : `${fmt(props.balance)} ${SYM} available`}</p>
          {err && <p className="error">{err}</p>}
          <div className="row">
            <button type="button" className="secondary" onClick={() => (setPicked(false), setStatus(null))}>
              Back
            </button>
            <button type="submit" disabled={!ready || quoting}>
              {quoting ? 'Preparing' : 'Review'}
            </button>
          </div>
        </form>
      ) : (
        <div className="review">
          <dl>
            <dt>To</dt>
            <dd>{contact?.name ?? short(to)}</dd>
            <dt>Amount</dt>
            <dd>{amount} {SYM}</dd>
            <dt>Network fee</dt>
            <dd>Up to {fmt(review.maxFee)} {SYM}, unused part is refunded</dd>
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
      {status && <p className="error">{status.text}</p>}
    </div>
  );
}

function ChainPicker({ open, onClose }: { open: boolean; onClose: () => void }) {
  return (
    <Sheet open={open} title="Network" onClose={onClose}>
      <p className="muted small">Your address is the same on every network. Switching locks the wallet; unlock again on the other network.</p>
      <ul className="people">
        {CHAINS.map((c) => (
          <li key={c.id}>
            <button className="person" disabled={c.id === W.NET.id} onClick={() => W.switchChain(c.id)}>
              <span className="glyph">{c.symbol}</span>
              <span>
                <strong>{c.name}</strong>
                <span className="muted small">{c.id === W.NET.id ? 'Current network' : `Pay fees in ${c.symbol}`}</span>
              </span>
            </button>
          </li>
        ))}
      </ul>
    </Sheet>
  );
}
