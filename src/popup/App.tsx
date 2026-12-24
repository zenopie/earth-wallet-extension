import React, { useCallback, useEffect, useState } from "react";
import {
  NetworkSettings,
  UANML,
  UERTH,
  denomSymbol,
  formatMicro,
  parseToMicro,
} from "../chain/config";
import type { ActivityItem } from "../chain/sync";
import type { VerifiedPaymentDisclosure } from "../chain/tx";
import type { ConnectScope, PendingApproval } from "../background/index";
import type { WalletMeta } from "../wallet/vault";

interface AccountSnapshot {
  chainId: string;
  id: string;
  name: string;
  address: string;
  shieldedAddress: string;
  handle: string;
  isRegistered: boolean;
  publicBalances: Record<string, string>;
  shieldedBalances: Record<string, string>;
  noteCount: number;
  verifiedHeight: number;
  lastSyncedAt: number;
  activity: ActivityItem[];
  network: NetworkSettings;
}

interface StatusResponse {
  hasVault: boolean;
  unlocked: boolean;
  wallets: WalletMeta[];
  activeId: string | null;
  account: AccountSnapshot | null;
  network: NetworkSettings;
  approvedOrigins: string[];
  originScopes?: Record<string, ConnectScope>;
  syncing: boolean;
  syncMessage: string;
  pendingApproval: PendingApproval | null;
}

async function popupCall<T = unknown>(
  action: string,
  payload: Record<string, unknown> = {},
): Promise<T> {
  const res = (await chrome.runtime.sendMessage({
    type: "POPUP_REQUEST",
    action,
    payload,
  })) as { ok: boolean; result?: T; error?: string };
  if (!res?.ok) throw new Error(res?.error || "Request failed");
  return res.result as T;
}

type SubView = "home" | "send" | "receive" | "shield";
type TabKey = "assets" | "activity" | "settings";

export default function App() {
  const [status, setStatus] = useState<StatusResponse | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  // Onboarding / Unlock states
  const [onboardMode, setOnboardMode] = useState<"choose" | "create" | "import">("choose");
  const [walletName, setWalletName] = useState("My Earth Wallet");
  const [password, setPassword] = useState("");
  const [importPhrase, setImportPhrase] = useState("");
  const [createdMnemonic, setCreatedMnemonic] = useState<string | null>(null);

  // Main dashboard states
  const [tab, setTab] = useState<TabKey>("assets");
  const [subView, setSubView] = useState<SubView>("home");
  const [copiedKey, setCopiedKey] = useState("");

  // Send / Shield form
  const [recipient, setRecipient] = useState("");
  const [denom, setDenom] = useState(UERTH);
  const [amountInput, setAmountInput] = useState("");
  const [sendMode, setSendMode] = useState<"shielded" | "public">("shielded");
  const [memo, setMemo] = useState("");

  // Settings form
  const [lcdInput, setLcdInput] = useState("");
  const [rpcInput, setRpcInput] = useState("");
  const [apiInput, setApiInput] = useState("");
  const [exportPass, setExportPass] = useState("");
  const [revealedMnemonic, setRevealedMnemonic] = useState("");
  const [viewingKeys, setViewingKeys] = useState<{
    fullViewingKey: string;
    incomingViewingKey: string;
    outgoingViewingKey: string;
  } | null>(null);
  const [disclosureInput, setDisclosureInput] = useState("");
  const [verifiedDisclosure, setVerifiedDisclosure] = useState<VerifiedPaymentDisclosure | null>(
    null,
  );

  const refreshStatus = useCallback(async () => {
    try {
      const s = await popupCall<StatusResponse>("GET_STATUS");
      setStatus(s);
      setLcdInput(s.network.lcdUrl);
      setRpcInput(s.network.rpcUrl);
      setApiInput(s.network.apiUrl);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void refreshStatus();
  }, [refreshStatus]);

  const copyText = (key: string, text: string) => {
    void navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(""), 1600);
  };

  if (!status) {
    return (
      <div className="app">
        <div className="main" style={{ justifyContent: "center", alignItems: "center" }}>
          <div className="muted">Loading Earth Wallet…</div>
        </div>
      </div>
    );
  }

  // 1. Backup confirmation right after wallet creation
  if (createdMnemonic) {
    const words = createdMnemonic.split(" ");
    return (
      <div className="app">
        <div className="header">
          <div className="brand">
            <img src="icons/icon48.png" alt="Earth" />
            <span className="brand-title">Back Up Recovery Phrase</span>
          </div>
        </div>
        <div className="main">
          <p className="muted" style={{ margin: 0 }}>
            Save these 12 words offline. They unlock both your public <span className="mono">earth1</span>{" "}
            and shielded <span className="mono">erthz1</span> accounts, and match Earth Wallet mobile.
          </p>
          <div className="mnemonic-grid">
            {words.map((w, i) => (
              <div key={i} className="word-chip">
                <span className="word-num">{i + 1}.</span>
                {w}
              </div>
            ))}
          </div>
          <button
            className="btn btn-secondary"
            onClick={() => copyText("seed", createdMnemonic)}
          >
            {copiedKey === "seed" ? "Copied Phrase" : "Copy Phrase"}
          </button>
          <button
            className="btn btn-primary"
            onClick={() => {
              setCreatedMnemonic(null);
              void refreshStatus();
            }}
          >
            I Saved It — Open Wallet
          </button>
        </div>
      </div>
    );
  }

  // 2. Onboarding (no vault yet)
  if (!status.hasVault) {
    const submitCreateOrImport = async () => {
      setError("");
      setBusy(true);
      try {
        const res = await popupCall<{ meta: WalletMeta; mnemonic: string }>("CREATE_OR_IMPORT", {
          name: walletName,
          password,
          mnemonic: onboardMode === "import" ? importPhrase : undefined,
        });
        setPassword("");
        setImportPhrase("");
        if (onboardMode === "create") {
          setCreatedMnemonic(res.mnemonic);
        } else {
          await refreshStatus();
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        setBusy(false);
      }
    };

    return (
      <div className="app">
        <div className="main" style={{ justifyContent: "center" }}>
          <div style={{ textAlign: "center", marginBottom: 8 }}>
            <img
              src="icons/icon128.png"
              alt="Earth Wallet"
              style={{ width: 64, height: 64, borderRadius: 16, marginBottom: 10 }}
            />
            <h1 style={{ margin: "0 0 6px", fontSize: 22 }}>Earth Wallet</h1>
            <p className="muted" style={{ margin: 0 }}>
              Private-by-default wallet for Earth Network (<span className="mono">earth-4</span>)
            </p>
          </div>

          {error && <div className="error-box">{error}</div>}

          {onboardMode === "choose" ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <button className="btn btn-primary" onClick={() => setOnboardMode("create")}>
                Create New Wallet
              </button>
              <button className="btn btn-secondary" onClick={() => setOnboardMode("import")}>
                Import Recovery Phrase
              </button>
            </div>
          ) : (
            <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div className="field">
                <label>Wallet Name</label>
                <input
                  className="input"
                  value={walletName}
                  onChange={(e) => setWalletName(e.target.value)}
                />
              </div>

              {onboardMode === "import" && (
                <div className="field">
                  <label>12 or 24-Word Recovery Phrase</label>
                  <textarea
                    className="textarea"
                    placeholder="abandon abandon …"
                    value={importPhrase}
                    onChange={(e) => setImportPhrase(e.target.value)}
                  />
                </div>
              )}

              <div className="field">
                <label>Vault Password (min 6 chars)</label>
                <input
                  className="input"
                  type="password"
                  placeholder="••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </div>

              <button
                className="btn btn-primary"
                disabled={busy || password.length < 6}
                onClick={submitCreateOrImport}
              >
                {busy
                  ? "Deriving Keys…"
                  : onboardMode === "create"
                    ? "Create Wallet"
                    : "Import Wallet"}
              </button>
              <button
                className="btn btn-secondary"
                disabled={busy}
                onClick={() => {
                  setOnboardMode("choose");
                  setError("");
                }}
              >
                Back
              </button>
            </div>
          )}
        </div>
      </div>
    );
  }

  // 3. Locked screen
  if (!status.unlocked) {
    const doUnlock = async (e: React.FormEvent) => {
      e.preventDefault();
      setError("");
      setBusy(true);
      try {
        await popupCall("UNLOCK", { password });
        setPassword("");
        await refreshStatus();
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        setBusy(false);
      }
    };

    return (
      <div className="app">
        <form className="main" style={{ justifyContent: "center" }} onSubmit={doUnlock}>
          <div style={{ textAlign: "center", marginBottom: 8 }}>
            <img
              src="icons/icon128.png"
              alt="Earth Wallet"
              style={{ width: 58, height: 58, borderRadius: 15, marginBottom: 10 }}
            />
            <h2 style={{ margin: "0 0 4px" }}>Unlock Earth Wallet</h2>
            <p className="muted" style={{ margin: 0 }}>
              {status.pendingApproval
                ? `${status.pendingApproval.origin} wants to connect`
                : "Enter your vault password"}
            </p>
          </div>
          {error && <div className="error-box">{error}</div>}
          <input
            className="input"
            type="password"
            placeholder="Password"
            autoFocus
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
          <button className="btn btn-primary" type="submit" disabled={busy || !password}>
            {busy ? "Unlocking…" : "Unlock"}
          </button>
        </form>
      </div>
    );
  }

  // 4. Pending dApp Approval screen
  if (status.pendingApproval) {
    const req = status.pendingApproval;
    const resolveReq = async (approve: boolean) => {
      setError("");
      setBusy(true);
      try {
        await popupCall("RESOLVE_APPROVAL", { id: req.id, approve });
        await refreshStatus();
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        setBusy(false);
      }
    };

    return (
      <div className="app">
        <div className="header">
          <div className="brand">
            <img src="icons/icon48.png" alt="Earth" />
            <span className="brand-title">Approve Request</span>
          </div>
          <span className={`badge ${req.isPrivate ? "" : "badge-muted"}`}>
            {req.isPrivate ? "ZK SHIELDED" : "PUBLIC"}
          </span>
        </div>
        <div className="main">
          <div className="card">
            <div className="eyebrow">Requesting Site</div>
            <div style={{ fontWeight: 700, fontSize: 14, marginTop: 4 }}>{req.siteTitle}</div>
            <div className="mono muted" style={{ marginTop: 2 }}>
              {req.origin}
            </div>
          </div>

          <div className="card">
            <div style={{ fontWeight: 700, fontSize: 16, marginBottom: 8 }}>{req.summaryTitle}</div>
            {req.summaryRows.map((r, i) => (
              <div key={i} className="row" style={{ alignItems: "flex-start", gap: 10 }}>
                <span className="muted" style={{ flexShrink: 0 }}>
                  {r.label}
                </span>
                <span
                  className={
                    r.label === "Contract" || r.label === "Method" || r.label === "Recipient"
                      ? "mono"
                      : undefined
                  }
                  style={{
                    fontWeight: 600,
                    fontSize: 12,
                    textAlign: "right",
                    wordBreak: "break-all",
                    ...(r.label === "Warning" ? { color: "#f87171" } : {}),
                  }}
                >
                  {r.value}
                </span>
              </div>
            ))}
            {req.payloadPreview && (
              <div style={{ marginTop: 10 }}>
                <div className="eyebrow" style={{ marginBottom: 4 }}>
                  Payload Preview
                </div>
                <pre
                  className="mono"
                  style={{
                    margin: 0,
                    padding: 8,
                    borderRadius: 8,
                    background: "rgba(0, 0, 0, 0.25)",
                    fontSize: 11,
                    lineHeight: 1.4,
                    maxHeight: 120,
                    overflow: "auto",
                    whiteSpace: "pre-wrap",
                    wordBreak: "break-all",
                  }}
                >
                  {req.payloadPreview}
                </pre>
              </div>
            )}
          </div>

          {error && <div className="error-box">{error}</div>}
          {busy && (
            <div className="ok-box">
              {req.isPrivate && req.method !== "connect"
                ? "Generating local UltraHonk zero-knowledge proof & broadcasting…"
                : "Processing request…"}
            </div>
          )}

          <div style={{ marginTop: "auto" }} className="btn-row">
            <button className="btn btn-secondary" disabled={busy} onClick={() => resolveReq(false)}>
              Reject
            </button>
            <button className="btn btn-primary" disabled={busy} onClick={() => resolveReq(true)}>
              {busy ? "Proving…" : req.method === "connect" ? "Connect" : "Approve"}
            </button>
          </div>
        </div>
      </div>
    );
  }

  const acc = status.account!;
  const shieldedErth = BigInt(acc.shieldedBalances[UERTH] ?? "0");
  const publicErth = BigInt(acc.publicBalances[UERTH] ?? "0");
  const totalErth = shieldedErth + publicErth;
  const shieldedAnml = BigInt(acc.shieldedBalances[UANML] ?? "0");

  const doSync = async () => {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      await popupCall("SYNC");
      setNotice("Synced with privacy indexer & verified root.");
      await refreshStatus();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const doSend = async () => {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      const micro = parseToMicro(amountInput).toString();
      const res = await popupCall<{ txHash: string }>("EXECUTE_ACTION", {
        method: "send",
        params: {
          recipient: recipient.trim(),
          denom,
          amount: micro,
          mode: recipient.trim().startsWith("erthz1") ? "shielded" : sendMode,
          memo,
        },
      });
      setNotice(`Sent! Tx ${res.txHash.slice(0, 14)}…`);
      setAmountInput("");
      setRecipient("");
      setSubView("home");
      await refreshStatus();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const doShield = async () => {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      const micro = parseToMicro(amountInput).toString();
      const res = await popupCall<{ txHash: string }>("EXECUTE_ACTION", {
        method: "shield",
        params: { denom: UERTH, amount: micro },
      });
      setNotice(`Shielded! Tx ${res.txHash.slice(0, 14)}…`);
      setAmountInput("");
      setSubView("home");
      await refreshStatus();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  // All asset rows (combine shielded + public)
  const allDenoms = Array.from(
    new Set([UERTH, UANML, ...Object.keys(acc.shieldedBalances), ...Object.keys(acc.publicBalances)]),
  );

  return (
    <div className="app">
      <div className="header">
        <div className="brand">
          <img src="icons/icon48.png" alt="Earth" />
          <span className="brand-title">{acc.name}</span>
          {acc.handle && <span className="handle-pill">@{acc.handle}</span>}
        </div>
        <div className="icon-row">
          <button className="icon-btn" disabled={busy} onClick={doSync} title="Sync shielded notes">
            {busy ? "…" : "Sync"}
          </button>
          <button
            className="icon-btn"
            onClick={async () => {
              await popupCall("LOCK");
              await refreshStatus();
            }}
            title="Lock wallet"
          >
            Lock
          </button>
        </div>
      </div>

      <div className="main">
        {error && <div className="error-box">{error}</div>}
        {notice && <div className="ok-box">{notice}</div>}

        {subView === "receive" ? (
          <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span style={{ fontWeight: 700, fontSize: 15 }}>Receive Assets</span>
              <button className="icon-btn" onClick={() => setSubView("home")}>
                Back
              </button>
            </div>
            <div>
              <div className="eyebrow" style={{ marginBottom: 6 }}>
                Shielded Address (Private ERTH &amp; ANML)
              </div>
              <div className="copy-box">{acc.shieldedAddress}</div>
              <button
                className="btn btn-primary"
                style={{ marginTop: 8 }}
                onClick={() => copyText("zaddr", acc.shieldedAddress)}
              >
                {copiedKey === "zaddr" ? "Copied Shielded Address" : "Copy Shielded Address"}
              </button>
            </div>
            <div>
              <div className="eyebrow" style={{ marginBottom: 6 }}>
                Public Address (Transparent ERTH)
              </div>
              <div className="copy-box">{acc.address}</div>
              <button
                className="btn btn-secondary"
                style={{ marginTop: 8 }}
                onClick={() => copyText("paddr", acc.address)}
              >
                {copiedKey === "paddr" ? "Copied Public Address" : "Copy Public Address"}
              </button>
            </div>
          </div>
        ) : subView === "send" ? (
          <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span style={{ fontWeight: 700, fontSize: 15 }}>Send</span>
              <button className="icon-btn" onClick={() => setSubView("home")}>
                Back
              </button>
            </div>
            <div className="field">
              <label>Recipient (erthz1… private or earth1… public)</label>
              <input
                className="input mono"
                placeholder="erthz1… or earth1…"
                value={recipient}
                onChange={(e) => setRecipient(e.target.value)}
              />
            </div>
            <div className="btn-row">
              <div className="field">
                <label>Asset</label>
                <select className="select" value={denom} onChange={(e) => setDenom(e.target.value)}>
                  <option value={UERTH}>ERTH</option>
                  <option value={UANML}>ANML</option>
                </select>
              </div>
              <div className="field">
                <label>Source</label>
                <select
                  className="select"
                  value={sendMode}
                  onChange={(e) => setSendMode(e.target.value as "shielded" | "public")}
                >
                  <option value="shielded">Shielded</option>
                  <option value="public">Public</option>
                </select>
              </div>
            </div>
            <div className="field">
              <label>Amount</label>
              <input
                className="input"
                placeholder="0.00"
                value={amountInput}
                onChange={(e) => setAmountInput(e.target.value)}
              />
            </div>
            <div className="field">
              <label>Memo (optional)</label>
              <input className="input" value={memo} onChange={(e) => setMemo(e.target.value)} />
            </div>
            <button
              className="btn btn-primary"
              disabled={busy || !recipient.trim() || !amountInput.trim()}
              onClick={doSend}
            >
              {busy ? "Proving & Sending…" : "Send Now"}
            </button>
          </div>
        ) : subView === "shield" ? (
          <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span style={{ fontWeight: 700, fontSize: 15 }}>Shield Public ERTH</span>
              <button className="icon-btn" onClick={() => setSubView("home")}>
                Back
              </button>
            </div>
            <p className="muted" style={{ margin: 0 }}>
              Move public ERTH ({formatMicro(publicErth)} available) into your shielded note pool so
              you can swap, send, and interact privately.
            </p>
            <div className="field">
              <label>Amount (ERTH)</label>
              <input
                className="input"
                placeholder="10"
                value={amountInput}
                onChange={(e) => setAmountInput(e.target.value)}
              />
            </div>
            <button
              className="btn btn-primary"
              disabled={busy || !amountInput.trim()}
              onClick={doShield}
            >
              {busy ? "Shielding…" : "Shield ERTH"}
            </button>
          </div>
        ) : (
          <>
            <div className="hero-card">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span className="eyebrow">Total ERTH Balance</span>
                <span className="badge">
                  {acc.isRegistered ? "Verified Human" : "earth-4"}
                </span>
              </div>
              <div className="hero-amount">{formatMicro(totalErth)} ERTH</div>
              <div className="hero-sub">
                <span>Shielded: {formatMicro(shieldedErth)}</span>
                <span>Public: {formatMicro(publicErth)}</span>
              </div>
              <div className="hero-sub" style={{ paddingTop: 4, borderTop: "1px solid var(--border)" }}>
                <span>Shielded ANML</span>
                <strong style={{ color: "var(--accent)" }}>{formatMicro(shieldedAnml)} ANML</strong>
              </div>
            </div>

            <div className="actions-grid">
              <button className="action-tile" onClick={() => setSubView("send")}>
                <span className="action-icon">↗</span>
                <span>Send</span>
              </button>
              <button className="action-tile" onClick={() => setSubView("receive")}>
                <span className="action-icon">↙</span>
                <span>Receive</span>
              </button>
              <button className="action-tile" onClick={() => setSubView("shield")}>
                <span className="action-icon">◈</span>
                <span>Shield</span>
              </button>
              <button
                className="action-tile"
                onClick={() => chrome.tabs.create({ url: "https://erth.network/markets" })}
              >
                <span className="action-icon">⇄</span>
                <span>Web App</span>
              </button>
            </div>

            <div className="tabs">
              {(["assets", "activity", "settings"] as TabKey[]).map((t) => (
                <button
                  key={t}
                  className={`tab-btn ${tab === t ? "active" : ""}`}
                  onClick={() => setTab(t)}
                >
                  {t[0].toUpperCase() + t.slice(1)}
                </button>
              ))}
            </div>

            {tab === "assets" && (
              <div className="card">
                {allDenoms.map((d) => {
                  const sh = BigInt(acc.shieldedBalances[d] ?? "0");
                  const pu = BigInt(acc.publicBalances[d] ?? "0");
                  return (
                    <div key={d} className="row">
                      <div>
                        <div style={{ fontWeight: 700, fontSize: 13.5 }}>{denomSymbol(d)}</div>
                        <div className="muted" style={{ fontSize: 11 }}>
                          Shielded {formatMicro(sh)} · Public {formatMicro(pu)}
                        </div>
                      </div>
                      <div style={{ fontWeight: 700, fontSize: 14, fontVariantNumeric: "tabular-nums" }}>
                        {formatMicro(sh + pu)}
                      </div>
                    </div>
                  );
                })}
                <div className="muted" style={{ marginTop: 8, fontSize: 11 }}>
                  {acc.lastSyncedAt
                    ? `Synced height #${acc.verifiedHeight.toLocaleString()} · ${acc.noteCount} shielded note(s)`
                    : "Tap Sync above to scan your shielded notes from api.erth.network."}
                </div>
              </div>
            )}

            {tab === "activity" && (
              <div className="card">
                {acc.activity.length === 0 ? (
                  <div className="muted" style={{ textAlign: "center", padding: "18px 0" }}>
                    No transactions sent from this browser yet.
                  </div>
                ) : (
                  acc.activity.map((item) => (
                    <div key={item.id} className="row">
                      <div>
                        <div style={{ fontWeight: 600, fontSize: 12.5 }}>{item.summary}</div>
                        <div className="muted" style={{ fontSize: 11 }}>
                          {new Date(item.timestamp).toLocaleTimeString()}
                        </div>
                      </div>
                      <div style={{ textAlign: "right" }}>
                        <div style={{ fontWeight: 600, fontSize: 12.5 }}>{item.amountText}</div>
                        <div style={{ display: "inline-flex", gap: 4, marginTop: 2 }}>
                          {item.paymentDisclosure && (
                            <button
                              className="icon-btn"
                              style={{ padding: "2px 6px", fontSize: 10 }}
                              onClick={() => copyText(`pay-${item.id}`, item.paymentDisclosure!)}
                              title="Copy per-tx erthpay1… payment disclosure"
                            >
                              {copiedKey === `pay-${item.id}` ? "Copied" : "Receipt"}
                            </button>
                          )}
                          {item.txHash && (
                            <button
                              className="icon-btn"
                              style={{ padding: "2px 6px", fontSize: 10 }}
                              onClick={() =>
                                chrome.tabs.create({
                                  url: `https://erth.network/explorer/tx/${item.txHash}`,
                                })
                              }
                            >
                              Explorer ↗
                            </button>
                          )}
                        </div>
                      </div>
                    </div>
                  ))
                )}
              </div>
            )}

            {tab === "settings" && (
              <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                <div className="card">
                  <div className="eyebrow" style={{ marginBottom: 8 }}>
                    Connected Sites ({status.approvedOrigins.length})
                  </div>
                  {status.approvedOrigins.length === 0 ? (
                    <div className="muted">No connected sites yet.</div>
                  ) : (
                    status.approvedOrigins.map((o) => {
                      const sc = status.originScopes?.[o] ?? "identity";
                      return (
                        <div key={o} className="row">
                          <div>
                            <div className="mono" style={{ fontSize: 11.5 }}>
                              {o}
                            </div>
                            <div className="muted" style={{ fontSize: 10.5 }}>
                              Scope: {sc.toUpperCase()}
                            </div>
                          </div>
                          <button
                            className="icon-btn"
                            onClick={async () => {
                              await popupCall("REVOKE_ORIGIN", { origin: o });
                              await refreshStatus();
                            }}
                          >
                            Revoke
                          </button>
                        </div>
                      );
                    })
                  )}
                </div>

                <div className="card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <div className="eyebrow">Viewing Keys (Read-Only · Cannot Spend)</div>
                  {viewingKeys ? (
                    <>
                      <div>
                        <div className="muted" style={{ fontSize: 11, marginBottom: 4 }}>
                          Full Viewing Key (<span className="mono">erthfvk1…</span> — incoming,
                          outgoing &amp; spends)
                        </div>
                        <div className="copy-box">{viewingKeys.fullViewingKey}</div>
                        <button
                          className="btn btn-secondary"
                          style={{ marginTop: 6 }}
                          onClick={() => copyText("fvk", viewingKeys.fullViewingKey)}
                        >
                          {copiedKey === "fvk" ? "Copied FVK" : "Copy Full Viewing Key"}
                        </button>
                      </div>
                      <div>
                        <div className="muted" style={{ fontSize: 11, marginBottom: 4 }}>
                          Incoming Viewing Key (<span className="mono">erthivk1…</span> — incoming
                          notes only)
                        </div>
                        <div className="copy-box">{viewingKeys.incomingViewingKey}</div>
                        <button
                          className="btn btn-secondary"
                          style={{ marginTop: 6 }}
                          onClick={() => copyText("ivk", viewingKeys.incomingViewingKey)}
                        >
                          {copiedKey === "ivk" ? "Copied IVK" : "Copy Incoming Viewing Key"}
                        </button>
                      </div>
                      <div>
                        <div className="muted" style={{ fontSize: 11, marginBottom: 4 }}>
                          Outgoing Viewing Key (<span className="mono">erthovk1…</span> — audit
                          sent notes)
                        </div>
                        <div className="copy-box">{viewingKeys.outgoingViewingKey}</div>
                        <button
                          className="btn btn-secondary"
                          style={{ marginTop: 6 }}
                          onClick={() => copyText("ovk", viewingKeys.outgoingViewingKey)}
                        >
                          {copiedKey === "ovk" ? "Copied OVK" : "Copy Outgoing Viewing Key"}
                        </button>
                      </div>
                      <button
                        className="icon-btn"
                        onClick={() => setViewingKeys(null)}
                      >
                        Hide Viewing Keys
                      </button>
                    </>
                  ) : (
                    <button
                      className="btn btn-secondary"
                      onClick={async () => {
                        setError("");
                        try {
                          const vk = await popupCall<{
                            fullViewingKey: string;
                            incomingViewingKey: string;
                            outgoingViewingKey: string;
                          }>("GET_VIEWING_KEYS");
                          setViewingKeys(vk);
                        } catch (err) {
                          setError(err instanceof Error ? err.message : String(err));
                        }
                      }}
                    >
                      Export Viewing Keys (FVK / IVK / OVK)
                    </button>
                  )}
                </div>

                <div className="card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <div className="eyebrow">Verify Payment Disclosure (erthpay1…)</div>
                  <input
                    className="input mono"
                    placeholder="erthpay1…"
                    value={disclosureInput}
                    onChange={(e) => setDisclosureInput(e.target.value)}
                  />
                  <button
                    className="btn btn-secondary"
                    disabled={busy || !disclosureInput.trim()}
                    onClick={async () => {
                      setError("");
                      setVerifiedDisclosure(null);
                      setBusy(true);
                      try {
                        const res = await popupCall<VerifiedPaymentDisclosure>(
                          "VERIFY_PAYMENT_DISCLOSURE",
                          { disclosure: disclosureInput.trim() },
                        );
                        setVerifiedDisclosure(res);
                      } catch (err) {
                        setError(err instanceof Error ? err.message : String(err));
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    {busy ? "Verifying…" : "Verify Receipt On-Chain"}
                  </button>
                  {verifiedDisclosure && (
                    <div className="ok-box" style={{ fontSize: 11.5 }}>
                      Verified: <strong>{formatMicro(verifiedDisclosure.value)} {denomSymbol(verifiedDisclosure.denom)}</strong>{" "}
                      to <span className="mono">{verifiedDisclosure.recipientAddress.slice(0, 14)}…</span>
                      {verifiedDisclosure.memoText ? ` (${verifiedDisclosure.memoText})` : ""}
                    </div>
                  )}
                </div>

                <div className="card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <div className="eyebrow">Node Endpoints</div>
                  <input
                    className="input mono"
                    value={lcdInput}
                    onChange={(e) => setLcdInput(e.target.value)}
                    placeholder="LCD URL"
                  />
                  <input
                    className="input mono"
                    value={apiInput}
                    onChange={(e) => setApiInput(e.target.value)}
                    placeholder="Privacy API URL"
                  />
                  <button
                    className="btn btn-secondary"
                    onClick={async () => {
                      await popupCall("SET_NETWORK", {
                        lcdUrl: lcdInput.trim(),
                        rpcUrl: rpcInput.trim(),
                        apiUrl: apiInput.trim(),
                      });
                      setNotice("Network settings saved.");
                    }}
                  >
                    Save Endpoints
                  </button>
                </div>

                <div className="card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <div className="eyebrow">Recovery Phrase</div>
                  {revealedMnemonic ? (
                    <>
                      <div className="copy-box">{revealedMnemonic}</div>
                      <button
                        className="btn btn-secondary"
                        onClick={() => setRevealedMnemonic("")}
                      >
                        Hide Phrase
                      </button>
                    </>
                  ) : (
                    <>
                      <input
                        className="input"
                        type="password"
                        placeholder="Enter password to reveal"
                        value={exportPass}
                        onChange={(e) => setExportPass(e.target.value)}
                      />
                      <button
                        className="btn btn-danger"
                        disabled={!exportPass}
                        onClick={async () => {
                          setError("");
                          try {
                            const r = await popupCall<{ mnemonic: string }>("EXPORT_MNEMONIC", {
                              password: exportPass,
                            });
                            setRevealedMnemonic(r.mnemonic);
                            setExportPass("");
                          } catch (err) {
                            setError(err instanceof Error ? err.message : String(err));
                          }
                        }}
                      >
                        Reveal Recovery Phrase
                      </button>
                    </>
                  )}
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
