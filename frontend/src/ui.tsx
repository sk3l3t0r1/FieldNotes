import { createContext, ReactNode, useCallback, useContext, useEffect, useRef, useState } from "react";
import { User } from "./api";

// ---------------------------------------------------------------- auth context
export const AuthCtx = createContext<{ user: User | null; logout: () => void; refresh: () => void }>({
  user: null, logout: () => {}, refresh: () => {},
});
export const useAuth = () => useContext(AuthCtx);

// ---------------------------------------------------------------- toasts
type Toast = { msg: string; err?: boolean } | null;
const ToastCtx = createContext<(msg: string, err?: boolean) => void>(() => {});
export const useToast = () => useContext(ToastCtx);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [t, setT] = useState<Toast>(null);
  const timer = useRef<number>();
  const show = useCallback((msg: string, err?: boolean) => {
    setT({ msg, err });
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setT(null), err ? 7000 : 3500);
  }, []);
  return (
    <ToastCtx.Provider value={show}>
      {children}
      {t && <div className={"toast" + (t.err ? " err" : "")} onClick={() => setT(null)}>{t.msg}</div>}
    </ToastCtx.Provider>
  );
}

// ---------------------------------------------------------------- data hook
export function useLoad<T>(fn: () => Promise<T>, deps: unknown[], pollMs?: number) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const reload = useCallback(async () => {
    try {
      const d = await fnRef.current();
      setData(d);
      setError(null);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);
  useEffect(() => {
    setLoading(true);
    reload();
    if (!pollMs) return;
    const id = window.setInterval(reload, pollMs);
    return () => window.clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  return { data, error, loading, reload, setData };
}

export function useDebounced<T>(v: T, ms = 300): T {
  const [d, setD] = useState(v);
  useEffect(() => {
    const id = window.setTimeout(() => setD(v), ms);
    return () => window.clearTimeout(id);
  }, [v, ms]);
  return d;
}

// ---------------------------------------------------------------- bits
export function Loading({ error }: { error?: string | null }) {
  return <div className="empty">{error ? <span style={{ color: "var(--red)" }}>{error}</span> : "Loading…"}</div>;
}

export function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);
  return (
    <div className="modal-back" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="panel modal">
        <div className="panel-head"><h2>{title}</h2><button className="btn ghost sm" onClick={onClose}>✕</button></div>
        <div className="panel-body">{children}</div>
      </div>
    </div>
  );
}

export function CopyBlock({ text }: { text: string }) {
  const toast = useToast();
  return (
    <div className="copy">
      <pre className="mono">{text}</pre>
      <button className="btn sm" style={{ position: "absolute", top: 6, right: 6 }}
        onClick={() => { navigator.clipboard?.writeText(text).then(() => toast("Copied"), () => toast("Copy failed", true)); }}>
        Copy
      </button>
    </div>
  );
}

export function Output({ text, max = 420 }: { text: string; max?: number }) {
  return <pre className="out" style={{ maxHeight: max }}>{text}</pre>;
}
