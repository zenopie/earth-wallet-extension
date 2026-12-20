// Earth Network chain endpoints, denoms, and formatting helpers.

export const EARTH_CHAIN_ID = "earth-2";
export const DEFAULT_LCD_URL = "https://lcd.erth.network";
export const DEFAULT_RPC_URL = "https://rpc.erth.network";
export const DEFAULT_API_URL = "https://api.erth.network";

export const UERTH = "uerth";
export const UANML = "uanml";
export const MICRO_DECIMALS = 6;
export const MIN_GAS_PRICE_UERTH = 0.005;

export interface NetworkSettings {
  lcdUrl: string;
  rpcUrl: string;
  apiUrl: string;
}

export const DEFAULT_NETWORK: NetworkSettings = {
  lcdUrl: DEFAULT_LCD_URL,
  rpcUrl: DEFAULT_RPC_URL,
  apiUrl: DEFAULT_API_URL,
};

export function denomSymbol(denom: string): string {
  if (denom === UERTH) return "ERTH";
  if (denom === UANML) return "ANML";
  if (denom.startsWith("dexlp/")) return `LP #${denom.slice(6)}`;
  if (denom.startsWith("derth/")) return "dERTH";
  return denom.toUpperCase();
}

export function formatMicro(micro: bigint | string | number, maxFrac = 4): string {
  const v = typeof micro === "bigint" ? micro : BigInt(String(micro || "0"));
  const neg = v < 0n;
  const abs = neg ? -v : v;
  const whole = abs / 1_000_000n;
  const frac = abs % 1_000_000n;
  const wholeStr = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  if (frac === 0n || maxFrac === 0) return (neg ? "-" : "") + wholeStr;
  const fracStr = frac.toString().padStart(6, "0").slice(0, maxFrac).replace(/0+$/, "");
  return fracStr ? `${neg ? "-" : ""}${wholeStr}.${fracStr}` : `${neg ? "-" : ""}${wholeStr}`;
}

export function parseToMicro(input: string): bigint {
  const clean = input.trim().replace(/,/g, "");
  if (!clean || !/^\d+(\.\d*)?$/.test(clean)) {
    throw new Error("Invalid amount");
  }
  const [whole, frac = ""] = clean.split(".");
  if (frac.length > MICRO_DECIMALS) {
    throw new Error(`Maximum ${MICRO_DECIMALS} decimal places`);
  }
  const padded = frac.padEnd(MICRO_DECIMALS, "0");
  return BigInt(whole) * 1_000_000n + BigInt(padded || "0");
}
