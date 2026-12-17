import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import Hls from "hls.js";
import "./styles.css";

/* ------------------------------------------------------------------ */
/* Types (mirror the Rust models in src-tauri/src/models.rs)           */
/* ------------------------------------------------------------------ */

type View =
  | "home"
  | "live"
  | "fixtures"
  | "channels"
  | "favourites"
  | "search"
  | "settings"
  | "player";

interface Match {
  id: string;
  sport: string;
  league: string;
  homeTeam: string;
  awayTeam: string;
  homeShort: string;
  awayShort: string;
  status: "live" | "upcoming" | "finished";
  /** Day relative to today: 0 = today, 1 = tomorrow, -1 = yesterday. */
  dayOffset: number;
  startLabel: string;
  clockLabel: string;
  homeScore: string;
  awayScore: string;
  venue: string;
  channelIds: string[];
  sample: boolean;
}

interface Channel {
  id: string;
  name: string;
  category: string;
  streamUrl: string;
  source: "demo" | "user";
  description: string;
  logoUrl: string | null;
}

interface Favourites {
  channelIds: string[];
  matchIds: string[];
}

interface Settings {
  autoplay: boolean;
  startMuted: boolean;
  compactCards: boolean;
  refreshSeconds: number;
  defaultCategory: string;
  /** Cap on automatic playback quality (rendition height); 0 = no cap. */
  maxHeight: number;
  /** Playback speed; one of PLAYBACK_RATES. */
  playbackRate: number;
  /** How video fills the player box. */
  resizeMode: ResizeMode;
  /** Preferred audio-track language/name from the stream; "" = stream default. */
  preferredAudioLang: string;
  /** Preferred subtitle language/name; "" = stream default, "off" = hidden. */
  preferredSubtitleLang: string;
}

type ResizeMode = "fit" | "stretch" | "zoom";

const RESIZE_MODES: { mode: ResizeMode; label: string }[] = [
  { mode: "fit", label: "Fit" },
  { mode: "stretch", label: "Stretch" },
  { mode: "zoom", label: "Zoom" },
];

const PLAYBACK_RATES = [0.5, 0.75, 1, 1.25, 1.5, 2];

const DEFAULT_SETTINGS: Settings = {
  autoplay: true,
  startMuted: true,
  compactCards: false,
  refreshSeconds: 30,
  defaultCategory: "All",
  maxHeight: 0,
  playbackRate: 1,
  resizeMode: "fit",
  preferredAudioLang: "",
  preferredSubtitleLang: "",
};

const ALLOWED_MAX_HEIGHTS = [0, 360, 480, 720, 1080];

/** Keep in step with package.json / Cargo.toml / tauri.conf.json. */
const APP_VERSION = "1.0.2";

/* ------------------------------------------------------------------ */
/* State                                                               */
/* ------------------------------------------------------------------ */

type FixtureFilter =
  | "all"
  | "live"
  | "today"
  | "finished"
  | "tomorrow"
  | "upcoming";

interface AppState {
  view: View;
  matches: Match[];
  demoChannels: Channel[];
  userChannels: Channel[];
  favourites: Favourites;
  settings: Settings;
  selectedCategory: string;
  fixtureFilter: FixtureFilter;
  searchQuery: string;
  playerChannelId: string | null;
  /** Channel ids offered as "Link 1..N" sources for the open player. */
  playerSources: string[];
  playerSourceIndex: number;
  playerFailoverNote: string | null;
  importMessage: { kind: "ok" | "error"; text: string } | null;
  directMessage: { kind: "ok" | "error"; text: string } | null;
  xtreamMessage: { kind: "ok" | "error"; text: string } | null;
  lastPlaylistUrl: string;
  /** Quick-opened stream that is not saved as a channel (player only). */
  quickChannel: Channel | null;
}

const state: AppState = {
  view: "home",
  matches: [],
  demoChannels: [],
  userChannels: [],
  favourites: { channelIds: [], matchIds: [] },
  settings: { ...DEFAULT_SETTINGS },
  selectedCategory: "All",
  fixtureFilter: "all",
  searchQuery: "",
  playerChannelId: null,
  playerSources: [],
  playerSourceIndex: 0,
  playerFailoverNote: null,
  importMessage: null,
  directMessage: null,
  xtreamMessage: null,
  lastPlaylistUrl: "",
  quickChannel: null,
};

let hls: Hls | null = null;
let refreshTimer: number | undefined;
let toastTimer: number | undefined;
let pendingConfirm: string | null = null;
let playerError: string | null = null;
/** Source indexes already tried since the last manual source pick. */
let failoverTried = new Set<number>();
/** Whether the window is pinned always-on-top (mini-player). Session only. */
let alwaysOnTop = false;
/** Which direct-form submit button was used: save only, or play now. */
let directIntent: "add" | "play" = "add";

/* ------------------------------------------------------------------ */
/* Browser-preview fallback data                                       */
/*                                                                     */
/* In the desktop app all data comes from Rust commands. This small    */
/* fallback only exists so `npm run dev` in a plain browser still      */
/* renders every screen; it is the same labelled sample/demo data.     */
/* ------------------------------------------------------------------ */

function fallbackDemo(
  id: string,
  name: string,
  category: string,
  streamUrl: string,
): Channel {
  return {
    id,
    name,
    category,
    streamUrl,
    source: "demo",
    description: "Public HLS test stream for player testing.",
    logoUrl: null,
  };
}

const FALLBACK_CHANNELS: Channel[] = [
  fallbackDemo(
    "demo-apple-bipbop",
    "Demo · Apple BipBop Advanced",
    "Test Streams",
    "https://devstreaming-cdn.apple.com/videos/streaming/examples/img_bipbop_adv_example_fmp4/master.m3u8",
  ),
  fallbackDemo(
    "demo-mux-bunny",
    "Demo · Mux Big Buck Bunny",
    "Demo VOD",
    "https://test-streams.mux.dev/x36xhzz/x36xhzz.m3u8",
  ),
  fallbackDemo(
    "demo-mux-live",
    "Demo · Mux Live Test",
    "Demo Live",
    "https://test-streams.mux.dev/pts_shift/master.m3u8",
  ),
  fallbackDemo(
    "demo-akamai-live",
    "Demo · Akamai Live Test",
    "Demo Live",
    "https://cph-p2p-msl.akamaized.net/hls/live/2000341/test/master.m3u8",
  ),
  fallbackDemo(
    "demo-unified-tears",
    "Demo · Tears of Steel",
    "Demo VOD",
    "https://demo.unified-streaming.com/k8s/features/stable/video/tears-of-steel/tears-of-steel.ism/.m3u8",
  ),
  fallbackDemo(
    "demo-bitmovin-sintel",
    "Demo · Sintel",
    "Demo VOD",
    "https://bitmovin-a.akamaihd.net/content/sintel/hls/playlist.m3u8",
  ),
];

const FALLBACK_MATCHES: Match[] = [
  {
    id: "sample-cricket-ind-aus",
    sport: "Cricket",
    league: "International T20 (sample)",
    homeTeam: "India",
    awayTeam: "Australia",
    homeShort: "IND",
    awayShort: "AUS",
    status: "live",
    dayOffset: 0,
    startLabel: "Today 19:00",
    clockLabel: "16.2 overs",
    homeScore: "164/4",
    awayScore: "Yet to bat",
    venue: "Sample Stadium, Mumbai",
    channelIds: ["demo-apple-bipbop", "demo-mux-bunny"],
    sample: true,
  },
  {
    id: "sample-football-eng-bra",
    sport: "Football",
    league: "International Friendly (sample)",
    homeTeam: "England",
    awayTeam: "Brazil",
    homeShort: "ENG",
    awayShort: "BRA",
    status: "live",
    dayOffset: 0,
    startLabel: "Today 20:45",
    clockLabel: "63'",
    homeScore: "2",
    awayScore: "1",
    venue: "Sample Arena, London",
    channelIds: ["demo-akamai-live", "demo-mux-live"],
    sample: true,
  },
  {
    id: "sample-cricket-mum-che",
    sport: "Cricket",
    league: "T20 League (sample)",
    homeTeam: "Mumbai",
    awayTeam: "Chennai",
    homeShort: "MUM",
    awayShort: "CHE",
    status: "upcoming",
    dayOffset: 0,
    startLabel: "Today 19:30",
    clockLabel: "",
    homeScore: "-",
    awayScore: "-",
    venue: "Sample Stadium, Mumbai",
    channelIds: ["demo-apple-bipbop"],
    sample: true,
  },
  {
    id: "sample-cricket-pak-nzl",
    sport: "Cricket",
    league: "ODI Series (sample)",
    homeTeam: "Pakistan",
    awayTeam: "New Zealand",
    homeShort: "PAK",
    awayShort: "NZL",
    status: "upcoming",
    dayOffset: 1,
    startLabel: "Tomorrow 14:00",
    clockLabel: "",
    homeScore: "-",
    awayScore: "-",
    venue: "Sample Stadium, Lahore",
    channelIds: ["demo-mux-bunny"],
    sample: true,
  },
  {
    id: "sample-football-ars-mci",
    sport: "Football",
    league: "Premier League (sample)",
    homeTeam: "Arsenal",
    awayTeam: "Manchester City",
    homeShort: "ARS",
    awayShort: "MCI",
    status: "finished",
    dayOffset: -1,
    startLabel: "Yesterday 21:00",
    clockLabel: "Full time",
    homeScore: "1",
    awayScore: "1",
    venue: "Sample Stadium, London",
    channelIds: [],
    sample: true,
  },
];

/* ------------------------------------------------------------------ */
/* Tauri bridge with localStorage fallback                             */
/* ------------------------------------------------------------------ */

function isTauri(): boolean {
  return "__TAURI_INTERNALS__" in window;
}

async function invokeOr<T>(
  command: string,
  args: Record<string, unknown>,
  fallback: () => T,
): Promise<T> {
  if (!isTauri()) return fallback();
  try {
    return await invoke<T>(command, args);
  } catch {
    return fallback();
  }
}

function localLoad<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    return raw ? (JSON.parse(raw) as T) : fallback;
  } catch {
    return fallback;
  }
}

function localSave(key: string, value: unknown): void {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Storage full/blocked: persistence is best-effort in preview mode.
  }
}

/* Loaded data (disk JSON via Rust, or localStorage in preview) is never
 * trusted blindly: shapes are checked field by field so a corrupt or
 * hand-edited file degrades to defaults instead of breaking the UI. */

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function sanitizeSettings(value: unknown): Settings {
  const raw = isRecord(value) ? value : {};
  const settings: Settings = { ...DEFAULT_SETTINGS };
  if (typeof raw.autoplay === "boolean") settings.autoplay = raw.autoplay;
  if (typeof raw.startMuted === "boolean") settings.startMuted = raw.startMuted;
  if (typeof raw.compactCards === "boolean") {
    settings.compactCards = raw.compactCards;
  }
  if (typeof raw.refreshSeconds === "number" && Number.isFinite(raw.refreshSeconds)) {
    settings.refreshSeconds = Math.min(300, Math.max(10, Math.round(raw.refreshSeconds)));
  }
  if (typeof raw.defaultCategory === "string" && raw.defaultCategory.trim()) {
    settings.defaultCategory = raw.defaultCategory.trim().slice(0, 64);
  }
  if (
    typeof raw.maxHeight === "number" &&
    ALLOWED_MAX_HEIGHTS.includes(raw.maxHeight)
  ) {
    settings.maxHeight = raw.maxHeight;
  }
  if (
    typeof raw.playbackRate === "number" &&
    PLAYBACK_RATES.includes(raw.playbackRate)
  ) {
    settings.playbackRate = raw.playbackRate;
  }
  if (
    raw.resizeMode === "fit" ||
    raw.resizeMode === "stretch" ||
    raw.resizeMode === "zoom"
  ) {
    settings.resizeMode = raw.resizeMode;
  }
  if (typeof raw.preferredAudioLang === "string") {
    settings.preferredAudioLang = raw.preferredAudioLang.trim().slice(0, 32);
  }
  if (typeof raw.preferredSubtitleLang === "string") {
    settings.preferredSubtitleLang = raw.preferredSubtitleLang
      .trim()
      .slice(0, 32);
  }
  return settings;
}

function sanitizeIdList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const seen = new Set<string>();
  const ids: string[] = [];
  for (const item of value) {
    if (typeof item !== "string") continue;
    const id = item.trim();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    ids.push(id);
    if (ids.length >= 1000) break;
  }
  return ids;
}

function sanitizeFavourites(value: unknown): Favourites {
  const raw = isRecord(value) ? value : {};
  return {
    channelIds: sanitizeIdList(raw.channelIds),
    matchIds: sanitizeIdList(raw.matchIds),
  };
}

function sanitizeUserChannels(value: unknown): Channel[] {
  if (!Array.isArray(value)) return [];
  const seenUrls = new Set<string>();
  const channels: Channel[] = [];
  for (const item of value) {
    if (!isRecord(item)) continue;
    const streamUrl =
      typeof item.streamUrl === "string" ? item.streamUrl.trim() : "";
    if (!/^https?:\/\//i.test(streamUrl) || seenUrls.has(streamUrl)) continue;
    seenUrls.add(streamUrl);
    const logoUrl =
      typeof item.logoUrl === "string" && /^https?:\/\//i.test(item.logoUrl)
        ? item.logoUrl
        : null;
    channels.push({
      id: typeof item.id === "string" && item.id ? item.id : `user-${channels.length}`,
      name:
        typeof item.name === "string" && item.name.trim()
          ? item.name.trim()
          : "Untitled channel",
      category:
        typeof item.category === "string" && item.category.trim()
          ? item.category.trim()
          : "My Streams",
      streamUrl,
      source: "user",
      description:
        typeof item.description === "string"
          ? item.description
          : "Stream added by you.",
      logoUrl,
    });
    if (channels.length >= 10000) break;
  }
  return channels;
}

async function persist(
  command: string,
  args: Record<string, unknown>,
  localKey: string,
  value: unknown,
): Promise<void> {
  localSave(localKey, value);
  if (!isTauri()) return;
  try {
    await invoke(command, args);
  } catch {
    toast("Could not save to the app data folder; kept a local copy instead.");
  }
}

async function saveFavourites(): Promise<void> {
  await persist(
    "save_favourites",
    { favourites: state.favourites },
    "cricdesk.favourites",
    state.favourites,
  );
}

async function saveUserChannels(): Promise<void> {
  await persist(
    "save_user_channels",
    { channels: state.userChannels },
    "cricdesk.userChannels",
    state.userChannels,
  );
}

async function saveSettings(): Promise<void> {
  localSave("cricdesk.settings", state.settings);
  if (!isTauri()) return;
  try {
    state.settings = await invoke<Settings>("save_settings", {
      settings: state.settings,
    });
  } catch {
    toast("Could not save settings to the app data folder.");
  }
}

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

function esc(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function hueOf(name: string): number {
  let hash = 0;
  for (let i = 0; i < name.length; i += 1) {
    hash = (hash * 31 + name.charCodeAt(i)) % 360;
  }
  return hash;
}

function avatarStyle(name: string): string {
  const hue = hueOf(name);
  return `background: linear-gradient(145deg, hsl(${hue} 65% 42%), hsl(${(hue + 40) % 360} 70% 26%))`;
}

function initials(name: string): string {
  const clean = name.replace(/^Demo\s*·\s*/i, "");
  const parts = clean.split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "?";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[1][0]).toUpperCase();
}

const ICONS: Record<string, string> = {
  home: '<path d="M3 10.5 12 3l9 7.5"/><path d="M5 9.5V21h14V9.5"/><path d="M9.5 21v-6h5v6"/>',
  live: '<circle cx="12" cy="12" r="2"/><path d="M7.5 7.5a6.4 6.4 0 0 0 0 9"/><path d="M16.5 7.5a6.4 6.4 0 0 1 0 9"/><path d="M4.9 4.9a10 10 0 0 0 0 14.2"/><path d="M19.1 4.9a10 10 0 0 1 0 14.2"/>',
  calendar:
    '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/>',
  tv: '<rect x="3" y="7" width="18" height="13" rx="2"/><path d="M8 3l4 4 4-4"/>',
  star: '<path d="M12 3l2.7 5.6 6.1.8-4.5 4.2 1.1 6.1L12 16.9l-5.4 2.8 1.1-6.1L3.2 9.4l6.1-.8z"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.5-4.5"/>',
  settings:
    '<path d="M4 7h9M19 7h1M4 17h3M13 17h7"/><circle cx="16" cy="7" r="2.4"/><circle cx="10" cy="17" r="2.4"/>',
  play: '<path d="M7 4.5v15l13-7.5z" fill="currentColor" stroke="none"/>',
  pause:
    '<path d="M7 5h3.6v14H7zM13.4 5H17v14h-3.6z" fill="currentColor" stroke="none"/>',
  refresh: '<path d="M20 12a8 8 0 1 1-2.3-5.6"/><path d="M20 3v5h-5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  trash:
    '<path d="M4 7h16M9 7V4h6v3M6 7l1 14h10l1-14M10 11v6M14 11v6"/>',
  back: '<path d="M19 12H5M11 6l-6 6 6 6"/>',
  maximize: '<path d="M8 3H3v5M16 3h5v5M8 21H3v-5M16 21h5v-5"/>',
  volume:
    '<path d="M4 10v4h4l5 4V6l-5 4H4z"/><path d="M16 9a4.2 4.2 0 0 1 0 6M18.5 6.5a8 8 0 0 1 0 11"/>',
  ball: '<circle cx="12" cy="12" r="9"/><path d="M6.5 5.5a12 12 0 0 1 0 13M17.5 5.5a12 12 0 0 0 0 13"/>',
  pin: '<path d="M9 4h6l-1 7 3 3H7l3-3z"/><path d="M12 14v7"/>',
  resize: '<path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/><rect x="9" y="9" width="6" height="6" rx="1"/>',
};

function icon(name: string): string {
  return (
    `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" ` +
    `stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ` +
    `aria-hidden="true">${ICONS[name] ?? ""}</svg>`
  );
}

function toast(message: string): void {
  const el = document.getElementById("toast");
  if (!el) return;
  el.textContent = message;
  el.classList.add("show");
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => el.classList.remove("show"), 3400);
}

function allChannels(): Channel[] {
  return [...state.userChannels, ...state.demoChannels];
}

function channelById(id: string): Channel | undefined {
  if (state.quickChannel?.id === id) return state.quickChannel;
  return allChannels().find((channel) => channel.id === id);
}

/** Sport-like categories first (cricket/football-led, like the original
 * app's sports grouping), then everything else alphabetically. Channel
 * categories come from playlist group-titles, so this is a heuristic
 * ordering over the existing category field, not a new data model. */
const SPORT_CATEGORY_RANK: [RegExp, number][] = [
  [/cricket/i, 0],
  [/football|soccer/i, 1],
  [/^sports?\b|live sports/i, 2],
  [/tennis/i, 3],
  [/basketball|nba/i, 4],
  [/hockey/i, 5],
  [/golf/i, 6],
  [/racing|motorsport|f1/i, 7],
  [/wrestling|boxing|mma|ufc/i, 8],
];

function categoryRank(category: string): number {
  for (const [pattern, rank] of SPORT_CATEGORY_RANK) {
    if (pattern.test(category)) return rank;
  }
  return 100;
}

function compareCategories(a: string, b: string): number {
  const byRank = categoryRank(a) - categoryRank(b);
  return byRank !== 0 ? byRank : a.localeCompare(b);
}

function matchById(id: string): Match | undefined {
  return state.matches.find((match) => match.id === id);
}

function categories(): string[] {
  const seen: string[] = [];
  for (const channel of allChannels()) {
    if (!seen.includes(channel.category)) seen.push(channel.category);
  }
  return seen.sort(compareCategories);
}

function liveMatches(): Match[] {
  return state.matches.filter((match) => match.status === "live");
}

function matchesFixtureFilter(match: Match, filter: FixtureFilter): boolean {
  switch (filter) {
    case "all":
      return true;
    case "live":
      return match.status === "live";
    case "today":
      return match.dayOffset === 0;
    case "finished":
      return match.status === "finished";
    case "tomorrow":
      return match.dayOffset === 1;
    case "upcoming":
      return match.status === "upcoming";
  }
}

function isFavChannel(id: string): boolean {
  return state.favourites.channelIds.includes(id);
}

function isFavMatch(id: string): boolean {
  return state.favourites.matchIds.includes(id);
}

function streamHost(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}

/* ------------------------------------------------------------------ */
/* Shell                                                               */
/* ------------------------------------------------------------------ */

const NAV_ITEMS: { view: View; label: string; icon: string }[] = [
  { view: "home", label: "Home", icon: "home" },
  { view: "live", label: "Live", icon: "live" },
  { view: "fixtures", label: "Fixtures", icon: "calendar" },
  { view: "channels", label: "Channels", icon: "tv" },
  { view: "favourites", label: "Favourites", icon: "star" },
  { view: "search", label: "Search", icon: "search" },
  { view: "settings", label: "Settings", icon: "settings" },
];

const VIEW_TITLES: Record<View, { title: string; sub: string }> = {
  home: { title: "Home", sub: "Live scores, fixtures and your channels" },
  live: { title: "Live now", sub: "Matches in play and demo live streams" },
  fixtures: { title: "Fixtures & scores", sub: "Sample dataset — scores tick while the app is open" },
  channels: { title: "Channels", sub: "Demo test streams plus playlists and streams you add" },
  favourites: { title: "Favourites", sub: "Your starred matches and channels" },
  search: { title: "Search", sub: "Find matches, teams and channels" },
  settings: { title: "Settings", sub: "Playback, interface and your local data" },
  player: { title: "Player", sub: "HLS playback" },
};

const appEl = document.getElementById("app");
if (!appEl) throw new Error("missing #app element");

appEl.innerHTML = `
  <a class="skip-link" href="#view">Skip to content</a>
  <div class="shell">
    <aside class="sidebar" aria-label="Sidebar">
      <div class="brand">
        <div class="brand-mark" style="color: var(--accent)">${icon("ball")}</div>
        <div>
          <div class="brand-name">Cric<span>Desk</span></div>
          <div class="brand-sub">Scores · Fixtures · HLS</div>
        </div>
      </div>
      <nav class="nav" id="nav" aria-label="Main"></nav>
      <div class="sidebar-foot">
        <strong>Sample data.</strong> Scores are a built-in demo dataset.
        Streams are legal public test streams, or playlists
        <em>you</em> add — nothing else ships with the app.
      </div>
    </aside>
    <div class="main-wrap">
      <header class="topbar">
        <div class="topbar-title">
          <h1 id="page-title">Home</h1>
          <p id="page-sub"></p>
        </div>
        <div class="search-box">
          ${icon("search")}
          <input id="search-input" type="search" placeholder="Search teams, matches, channels…  ( / )" aria-label="Search teams, matches and channels" aria-keyshortcuts="/" autocomplete="off" />
        </div>
        <div class="clock" id="clock" aria-hidden="true"></div>
        <button class="icon-btn" id="refresh-btn" data-action="refresh" title="Refresh scores" aria-label="Refresh scores">${icon("refresh")}</button>
      </header>
      <main id="view" aria-label="Main content" tabindex="-1"></main>
    </div>
  </div>
  <div class="toast" id="toast" role="status" aria-live="polite"></div>
`;

const viewEl = document.getElementById("view") as HTMLElement;
const navEl = document.getElementById("nav") as HTMLElement;

/* ------------------------------------------------------------------ */
/* Cards                                                               */
/* ------------------------------------------------------------------ */

function statusPill(match: Match): string {
  if (match.status === "live") {
    return `<span class="pill live"><span class="live-dot"></span>Live</span>`;
  }
  if (match.status === "upcoming") {
    return `<span class="pill upcoming">Upcoming</span>`;
  }
  return `<span class="pill">Finished</span>`;
}

function favMatchBtn(match: Match): string {
  const active = isFavMatch(match.id) ? " active" : "";
  const label = isFavMatch(match.id) ? "Remove from favourites" : "Add to favourites";
  return `<button class="fav-btn${active}" data-action="toggle-fav-match" data-id="${esc(match.id)}" title="${label}" aria-label="${label}" aria-pressed="${isFavMatch(match.id)}">${icon("star")}</button>`;
}

function favChannelBtn(channel: Channel): string {
  const active = isFavChannel(channel.id) ? " active" : "";
  const label = isFavChannel(channel.id) ? "Remove from favourites" : "Add to favourites";
  return `<button class="fav-btn${active}" data-action="toggle-fav-channel" data-id="${esc(channel.id)}" title="${label}" aria-label="${label}" aria-pressed="${isFavChannel(channel.id)}">${icon("star")}</button>`;
}

function matchCard(match: Match): string {
  const clock =
    match.status === "live"
      ? `<span class="clock-label">${esc(match.clockLabel)}</span>`
      : `<span>${esc(match.clockLabel || match.startLabel)}</span>`;
  const watch =
    match.channelIds.length > 0
      ? `<button class="btn small primary" data-action="watch-match" data-id="${esc(match.id)}">${icon("play")} Watch demo</button>`
      : "";
  return `
    <article class="match-card">
      <div class="match-top">
        ${statusPill(match)}
        <span class="match-league">${esc(match.sport)} · ${esc(match.league)}</span>
        ${match.sample ? '<span class="pill sample">Sample</span>' : ""}
        ${favMatchBtn(match)}
      </div>
      <div class="teams">
        <div class="team-row">
          <div class="crest small" style="${avatarStyle(match.homeTeam)}">${esc(match.homeShort)}</div>
          <div class="team-name">${esc(match.homeTeam)}</div>
          <div class="team-score">${esc(match.homeScore)}</div>
        </div>
        <div class="team-row">
          <div class="crest small" style="${avatarStyle(match.awayTeam)}">${esc(match.awayShort)}</div>
          <div class="team-name">${esc(match.awayTeam)}</div>
          <div class="team-score">${esc(match.awayScore)}</div>
        </div>
      </div>
      <div class="match-meta">
        ${clock}
        <span>${esc(match.venue)}</span>
        <span class="spacer"></span>
        ${watch}
      </div>
    </article>`;
}

function channelCard(channel: Channel): string {
  const sourcePill =
    channel.source === "demo"
      ? '<span class="pill demo">Demo stream</span>'
      : '<span class="pill upcoming">Your stream</span>';
  const logo = channel.logoUrl
    ? `<img src="${esc(channel.logoUrl)}" alt="" loading="lazy" />`
    : "";
  const remove =
    channel.source === "user"
      ? `<button class="icon-btn" data-action="remove-channel" data-id="${esc(channel.id)}" title="Remove channel" aria-label="Remove channel">${icon("trash")}</button>`
      : "";
  return `
    <article class="channel-card">
      <div class="channel-head">
        <div class="channel-avatar" style="${avatarStyle(channel.name)}">${esc(initials(channel.name))}${logo}</div>
        <div style="flex:1; min-width:0">
          <div class="channel-name">${esc(channel.name)}</div>
          <div style="display:flex; gap:6px; margin-top:6px; flex-wrap:wrap">
            <span class="pill">${esc(channel.category)}</span>${sourcePill}
          </div>
        </div>
        ${favChannelBtn(channel)}
      </div>
      <p class="channel-desc">${esc(channel.description)}</p>
      <div class="channel-actions">
        <button class="btn primary" data-action="open-channel" data-id="${esc(channel.id)}">${icon("play")} Watch</button>
        ${remove}
      </div>
    </article>`;
}

function sectionHead(title: string, hint = ""): string {
  return `<div class="section-head"><h2>${esc(title)}</h2>${
    hint ? `<p class="hint">${esc(hint)}</p>` : ""
  }</div>`;
}

function emptyState(title: string, body: string, action = ""): string {
  return `<div class="empty"><h3>${esc(title)}</h3><p>${esc(body)}</p>${action}</div>`;
}

/* ------------------------------------------------------------------ */
/* Views                                                               */
/* ------------------------------------------------------------------ */

function homeView(): string {
  const featured = liveMatches()[0] ?? state.matches[0];
  const upcoming = state.matches.filter((m) => m.status === "upcoming");
  const channels = allChannels().slice(0, 4);

  const hero = featured
    ? `
      <section class="hero">
        <div class="hero-top">
          ${statusPill(featured)}
          <span class="hero-league">${esc(featured.sport)} · ${esc(featured.league)} · ${esc(featured.venue)}</span>
          <span class="pill sample">Sample data</span>
        </div>
        <div class="hero-teams">
          <div class="hero-team">
            <div class="crest" style="${avatarStyle(featured.homeTeam)}">${esc(featured.homeShort)}</div>
            <div class="name">${esc(featured.homeTeam)}</div>
          </div>
          <div>
            <div class="hero-score">${esc(featured.homeScore)} <span style="color:var(--muted)">–</span> ${esc(featured.awayScore)}</div>
            <div class="hero-clock">${esc(featured.clockLabel || featured.startLabel)}</div>
          </div>
          <div class="hero-team">
            <div class="crest" style="${avatarStyle(featured.awayTeam)}">${esc(featured.awayShort)}</div>
            <div class="name">${esc(featured.awayTeam)}</div>
          </div>
        </div>
        <div class="hero-actions">
          ${
            featured.channelIds.length > 0
              ? `<button class="btn primary" data-action="watch-match" data-id="${esc(featured.id)}">${icon("play")} Watch demo stream</button>`
              : ""
          }
          <button class="btn" data-action="nav" data-view="fixtures">All fixtures</button>
          <button class="btn" data-action="nav" data-view="channels">Add your playlist</button>
        </div>
      </section>`
    : emptyState("No matches yet", "Sample matches could not be loaded.");

  return `
    ${hero}
    <div class="stats">
      <div class="stat"><div class="value">${liveMatches().length}</div><div class="label">Live now (sample)</div></div>
      <div class="stat"><div class="value">${upcoming.length}</div><div class="label">Upcoming</div></div>
      <div class="stat"><div class="value">${allChannels().length}</div><div class="label">Channels</div></div>
      <div class="stat"><div class="value">${state.favourites.channelIds.length + state.favourites.matchIds.length}</div><div class="label">Favourites</div></div>
    </div>
    <section class="section">
      ${sectionHead("Live now", "Sample scores tick every minute while the app is open")}
      ${
        liveMatches().length > 0
          ? `<div class="grid-cards">${liveMatches().map(matchCard).join("")}</div>`
          : emptyState("Nothing live right now", "Check the fixtures for what is coming up.")
      }
    </section>
    <section class="section">
      ${sectionHead("Coming up")}
      ${
        upcoming.length > 0
          ? `<div class="grid-cards">${upcoming.slice(0, 3).map(matchCard).join("")}</div>`
          : emptyState("Nothing coming up", "No upcoming matches in the sample dataset.")
      }
    </section>
    <section class="section">
      ${sectionHead("Channels", "Legal demo test streams, plus anything you add yourself")}
      <div class="channel-grid">${channels.map(channelCard).join("")}</div>
    </section>`;
}

function liveView(): string {
  const demoLive = state.demoChannels.filter((c) => c.category === "Demo Live");
  const userChannels = state.userChannels;
  return `
    <section>
      ${sectionHead("Live matches", "Sample dataset")}
      ${
        liveMatches().length > 0
          ? `<div class="grid-cards">${liveMatches().map(matchCard).join("")}</div>`
          : emptyState("No live matches", "Nothing is in play in the sample dataset right now.")
      }
    </section>
    <section class="section">
      ${sectionHead("Demo live streams", "Public test streams published for player testing")}
      ${
        demoLive.length > 0
          ? `<div class="channel-grid">${demoLive.map(channelCard).join("")}</div>`
          : emptyState("No demo live streams", "The built-in demo live streams could not be loaded.")
      }
    </section>
    ${
      userChannels.length > 0
        ? `<section class="section">
             ${sectionHead("Your channels")}
             <div class="channel-grid">${userChannels.map(channelCard).join("")}</div>
           </section>`
        : ""
    }`;
}

function fixturesView(): string {
  const filters: { key: FixtureFilter; label: string }[] = [
    { key: "all", label: "All" },
    { key: "live", label: "Live" },
    { key: "today", label: "Today" },
    { key: "finished", label: "Finished" },
    { key: "tomorrow", label: "Tomorrow" },
    { key: "upcoming", label: "Upcoming" },
  ];
  const filtered = state.matches.filter((m) =>
    matchesFixtureFilter(m, state.fixtureFilter),
  );
  const chips = filters
    .map((filter) => {
      const count = state.matches.filter((m) =>
        matchesFixtureFilter(m, filter.key),
      ).length;
      const active = state.fixtureFilter === filter.key ? " active" : "";
      return `<button class="chip${active}" data-action="fixture-filter" data-filter="${filter.key}" aria-pressed="${state.fixtureFilter === filter.key}">${filter.label} (${count})</button>`;
    })
    .join("");
  return `
    <div class="eyebrow">Events · Sample dataset</div>
    <div class="chip-row">${chips}</div>
    ${
      filtered.length > 0
        ? `<div class="grid-cards">${filtered.map(matchCard).join("")}</div>`
        : emptyState(
            "No matches here",
            "No sample matches match this filter right now.",
            `<button class="btn primary" data-action="fixture-filter" data-filter="all">Show all matches</button>`,
          )
    }
    <p class="hint" style="margin-top:18px">
      These fixtures and scores are built-in sample data, clearly labelled as such.
      The backend sits behind a provider trait, so a real scores API can be plugged
      in later without changing this screen.
    </p>`;
}

function channelsView(): string {
  const cats = ["All", ...categories()];
  const chips = cats
    .map((category) => {
      const active = state.selectedCategory === category ? " active" : "";
      return `<button class="chip${active}" data-action="category" data-category="${esc(category)}" aria-pressed="${state.selectedCategory === category}">${esc(category)}</button>`;
    })
    .join("");
  const filtered =
    state.selectedCategory === "All"
      ? allChannels()
      : allChannels().filter((c) => c.category === state.selectedCategory);

  const importMsg = state.importMessage
    ? `<div class="form-msg ${state.importMessage.kind}" id="import-msg" role="status" aria-live="polite">${esc(state.importMessage.text)}</div>`
    : `<div class="form-msg" id="import-msg" role="status" aria-live="polite"></div>`;
  const directMsg = state.directMessage
    ? `<div class="form-msg ${state.directMessage.kind}" id="direct-msg" role="status" aria-live="polite">${esc(state.directMessage.text)}</div>`
    : `<div class="form-msg" id="direct-msg" role="status" aria-live="polite"></div>`;
  const xtreamMsg = state.xtreamMessage
    ? `<div class="form-msg ${state.xtreamMessage.kind}" id="xtream-msg" role="status" aria-live="polite">${esc(state.xtreamMessage.text)}</div>`
    : `<div class="form-msg" id="xtream-msg" role="status" aria-live="polite"></div>`;

  // "All" groups channels under their category (sport-like categories
  // first, see compareCategories); a single category stays a flat grid.
  const grouped = state.selectedCategory === "All" && categories().length > 1;
  const channelSections =
    filtered.length === 0
      ? emptyState(
          "No channels in this category",
          "Import a playlist or add a stream URL below, or browse everything.",
          `<button class="btn primary" data-action="category" data-category="All">Show all channels</button>`,
        )
      : grouped
        ? categories()
            .map((category) => {
              const inCategory = filtered.filter(
                (c) => c.category === category,
              );
              if (inCategory.length === 0) return "";
              return `<section class="section" style="margin-top:24px">
                ${sectionHead(category, `${inCategory.length} channel(s)`)}
                <div class="channel-grid">${inCategory.map(channelCard).join("")}</div>
              </section>`;
            })
            .join("")
        : `<div class="channel-grid">${filtered.map(channelCard).join("")}</div>`;

  return `
    <div class="eyebrow">Browse</div>
    <div class="chip-row">${chips}</div>
    ${channelSections}
    <div class="two-col">
      <section class="panel">
        <h3>Import your M3U playlist</h3>
        <p class="hint">
          Paste a playlist URL you have the rights to use. It is downloaded and
          parsed by the app backend (no browser CORS limits) and stored only on
          this device.
        </p>
        <form class="form-grid" id="playlist-form">
          <div class="field">
            <label for="playlist-url">Playlist URL (.m3u / .m3u8)</label>
            <input id="playlist-url" name="url" type="url" required
              placeholder="https://example.com/my-playlist.m3u"
              value="${esc(state.lastPlaylistUrl)}" />
          </div>
          ${importMsg}
          <button class="btn primary" type="submit" id="playlist-submit">${icon("plus")} Import playlist</button>
        </form>
      </section>
      <section class="panel">
        <h3>Add or quick-open a stream</h3>
        <p class="hint">
          Paste any HLS stream URL (.m3u8) you are entitled to watch.
          <strong>Play now</strong> opens it immediately; untick
          “Save as channel” to watch without keeping it. Saved streams
          stay only on this device. (<kbd>Ctrl</kbd>+<kbd>O</kbd> jumps here.)
        </p>
        <form class="form-grid" id="direct-form">
          <div class="field">
            <label for="direct-url">Stream URL (.m3u8)</label>
            <input id="direct-url" name="url" type="url" required placeholder="https://example.com/stream.m3u8" />
          </div>
          <div class="field">
            <label for="direct-name">Channel name (optional)</label>
            <input id="direct-name" name="name" type="text" placeholder="Defaults to the stream host" />
          </div>
          <div class="field">
            <label for="direct-category">Category</label>
            <input id="direct-category" name="category" type="text" placeholder="My Streams" />
          </div>
          <label class="check-row" for="direct-save">
            <input id="direct-save" name="save" type="checkbox" checked />
            Save as channel
          </label>
          ${directMsg}
          <div style="display:flex; gap:10px; flex-wrap:wrap">
            <button class="btn primary" type="submit" id="direct-play-btn">${icon("play")} Play now</button>
            <button class="btn" type="submit" id="direct-add-btn">${icon("plus")} Add channel</button>
          </div>
        </form>
      </section>
      <section class="panel">
        <h3>Xtream Codes login</h3>
        <p class="hint">
          Sign in to <em>your own</em> Xtream Codes provider to import its
          playlist. Your credentials are sent only to the server you enter
          below, for that one request — the login itself is never stored by
          CricDesk. Imported channels are saved locally like any playlist;
          note that some providers embed your username and password in the
          stream URLs themselves.
        </p>
        <form class="form-grid" id="xtream-form">
          <div class="field">
            <label for="xtream-server">Server URL</label>
            <input id="xtream-server" name="server" type="url" required
              placeholder="http://example.com:8080" autocomplete="off" />
          </div>
          <div class="field">
            <label for="xtream-username">Username</label>
            <input id="xtream-username" name="username" type="text" required
              placeholder="Your provider username" autocomplete="off" />
          </div>
          <div class="field">
            <label for="xtream-password">Password</label>
            <input id="xtream-password" name="password" type="password" required
              placeholder="Your provider password" autocomplete="off" />
          </div>
          ${xtreamMsg}
          <button class="btn primary" type="submit" id="xtream-submit">${icon("plus")} Import from Xtream</button>
        </form>
      </section>
    </div>
    <p class="hint" style="margin-top:18px">
      CricDesk ships no third-party channels. Built-in entries are public test
      streams from Apple, Mux, Akamai, Unified Streaming and Bitmovin, labelled
      “Demo”. Only add playlists and streams you have the rights to use.
    </p>`;
}

function favouritesView(): string {
  const favMatches = state.matches.filter((m) => isFavMatch(m.id));
  const favChannels = allChannels().filter((c) => isFavChannel(c.id));
  if (favMatches.length === 0 && favChannels.length === 0) {
    return emptyState(
      "No favourites yet",
      "Tap the star on any match or channel and it will be kept here, saved on this device between launches.",
      `<button class="btn primary" data-action="nav" data-view="channels">Browse channels</button>`,
    );
  }
  return `
    ${
      favMatches.length > 0
        ? `<section>${sectionHead("Favourite matches")}<div class="grid-cards">${favMatches.map(matchCard).join("")}</div></section>`
        : ""
    }
    ${
      favChannels.length > 0
        ? `<section class="section">${sectionHead("Favourite channels")}<div class="channel-grid">${favChannels.map(channelCard).join("")}</div></section>`
        : ""
    }`;
}

function searchView(): string {
  const query = state.searchQuery.trim().toLowerCase();
  if (!query) {
    const suggestions = ["Cricket", "Football", "India", "Demo", "Tennis"];
    return `
      ${emptyState("Search CricDesk", "Type in the search box above to find teams, matches and channels.")}
      <div class="chip-row" style="justify-content:center">
        ${suggestions
          .map(
            (term) =>
              `<button class="chip" data-action="search-suggestion" data-query="${esc(term)}">${esc(term)}</button>`,
          )
          .join("")}
      </div>`;
  }
  const matches = state.matches.filter((m) =>
    [m.homeTeam, m.awayTeam, m.league, m.sport, m.venue]
      .join(" ")
      .toLowerCase()
      .includes(query),
  );
  const channels = allChannels().filter((c) =>
    [c.name, c.category, c.description].join(" ").toLowerCase().includes(query),
  );
  if (matches.length === 0 && channels.length === 0) {
    return emptyState(
      `No results for “${state.searchQuery.trim()}”`,
      "Try a team name, a sport, or a channel category — or browse the full channel list.",
      `<button class="btn" data-action="clear-search">Clear search</button>
       <button class="btn primary" data-action="nav" data-view="channels">Browse channels</button>`,
    );
  }
  return `
    ${
      matches.length > 0
        ? `<section>${sectionHead(`Matches (${matches.length})`)}<div class="grid-cards">${matches.map(matchCard).join("")}</div></section>`
        : ""
    }
    ${
      channels.length > 0
        ? `<section class="section">${sectionHead(`Channels (${channels.length})`)}<div class="channel-grid">${channels.map(channelCard).join("")}</div></section>`
        : ""
    }`;
}

function settingSwitch(
  key: "autoplay" | "startMuted" | "compactCards",
  title: string,
  desc: string,
): string {
  const checked = state.settings[key] ? "checked" : "";
  return `
    <div class="setting-row">
      <div class="setting-text">
        <div class="title">${esc(title)}</div>
        <div class="desc">${esc(desc)}</div>
      </div>
      <label class="switch">
        <input type="checkbox" data-setting="${key}" ${checked} aria-label="${esc(title)}" />
        <span class="track"></span>
      </label>
    </div>`;
}

function confirmButton(action: string, label: string, confirmLabel: string): string {
  const pending = pendingConfirm === action;
  return `<button class="btn danger" data-action="${action}">${esc(pending ? confirmLabel : label)}</button>`;
}

function settingsView(): string {
  const categoryOptions = ["All", ...categories()]
    .map((category) => {
      const selected = state.settings.defaultCategory === category ? "selected" : "";
      return `<option value="${esc(category)}" ${selected}>${esc(category)}</option>`;
    })
    .join("");
  const refreshOptions = [15, 30, 60, 120]
    .map((seconds) => {
      const selected = state.settings.refreshSeconds === seconds ? "selected" : "";
      return `<option value="${seconds}" ${selected}>Every ${seconds}s</option>`;
    })
    .join("");
  const maxHeightOptions = ALLOWED_MAX_HEIGHTS.map((height) => {
    const selected = state.settings.maxHeight === height ? "selected" : "";
    const label = height === 0 ? "Auto (no cap)" : `${height}p max`;
    return `<option value="${height}" ${selected}>${label}</option>`;
  }).join("");

  return `
    <div class="two-col" style="margin-top:0">
      <section class="panel">
        <h3>Playback</h3>
        <div class="settings-list">
          ${settingSwitch("autoplay", "Autoplay streams", "Start playing as soon as a channel opens.")}
          ${settingSwitch("startMuted", "Start muted", "Begin playback muted; unmute in the player. Helps autoplay succeed.")}
          <div class="setting-row">
            <div class="setting-text">
              <div class="title">Maximum quality</div>
              <div class="desc">Caps automatic quality at this rendition height — handy on weak connections. Picking a quality manually in the player still overrides it.</div>
            </div>
            <select data-setting-select="maxHeight" aria-label="Maximum playback quality">${maxHeightOptions}</select>
          </div>
        </div>
      </section>
      <section class="panel">
        <h3>Interface</h3>
        <div class="settings-list">
          ${settingSwitch("compactCards", "Compact cards", "Tighter spacing on match and channel cards.")}
          <div class="setting-row">
            <div class="setting-text">
              <div class="title">Default channel category</div>
              <div class="desc">Selected in Channels when the app opens.</div>
            </div>
            <select data-setting-select="defaultCategory" aria-label="Default channel category">${categoryOptions}</select>
          </div>
          <div class="setting-row">
            <div class="setting-text">
              <div class="title">Score refresh</div>
              <div class="desc">How often live sample scores are re-fetched.</div>
            </div>
            <select data-setting-select="refreshSeconds" aria-label="Score refresh interval">${refreshOptions}</select>
          </div>
        </div>
      </section>
      <section class="panel">
        <h3>Your local data</h3>
        <p class="hint">
          ${state.userChannels.length} added channel(s) and
          ${state.favourites.channelIds.length + state.favourites.matchIds.length}
          favourite(s) are stored as JSON in the app data folder on this device.
          Nothing is uploaded anywhere.
        </p>
        <div style="display:flex; gap:10px; flex-wrap:wrap; margin-top:14px">
          ${confirmButton("clear-favourites", "Clear favourites", "Click again to clear favourites")}
          ${confirmButton("clear-user-channels", "Remove my channels", "Click again to remove my channels")}
        </div>
      </section>
      <section class="panel">
        <h3>Keyboard shortcuts</h3>
        <dl class="shortcut-list">
          <div><dt><kbd>/</kbd> or <kbd>Ctrl</kbd>+<kbd>K</kbd></dt><dd>Focus search</dd></div>
          <div><dt><kbd>Esc</kbd></dt><dd>Leave the player / clear search</dd></div>
          <div><dt><kbd>Space</kbd> or <kbd>K</kbd></dt><dd>Play / pause (player)</dd></div>
          <div><dt><kbd>F</kbd></dt><dd>Fullscreen (player)</dd></div>
          <div><dt><kbd>M</kbd></dt><dd>Mute / unmute (player)</dd></div>
          <div><dt><kbd>←</kbd> <kbd>→</kbd></dt><dd>Seek 10 seconds (player)</dd></div>
          <div><dt><kbd>↑</kbd> <kbd>↓</kbd></dt><dd>Volume (player)</dd></div>
          <div><dt><kbd>&lt;</kbd> <kbd>&gt;</kbd></dt><dd>Playback speed 0.5×–2× (player)</dd></div>
          <div><dt><kbd>R</kbd></dt><dd>Resize mode: fit / stretch / zoom (player)</dd></div>
          <div><dt><kbd>T</kbd></dt><dd>Mini-player: keep window on top (player)</dd></div>
          <div><dt><kbd>Ctrl</kbd>+<kbd>O</kbd></dt><dd>Quick-open a stream URL</dd></div>
        </dl>
      </section>
      <section class="panel">
        <h3>About CricDesk</h3>
        <p class="hint">
          Version ${APP_VERSION}. Scores and fixtures are a built-in sample dataset,
          labelled “Sample” in the UI, with live clocks simulated locally.
          Built-in channels are public demo/test HLS streams (Apple, Mux,
          Akamai, Unified Streaming, Bitmovin). Any other stream in the app is
          one you added yourself. CricDesk is an original clean-room app and is
          not affiliated with any broadcaster or streaming service.
        </p>
      </section>
    </div>`;
}

function playerView(): string {
  const channel = state.playerChannelId
    ? channelById(state.playerChannelId)
    : undefined;
  if (!channel) {
    return emptyState(
      "No channel selected",
      "Pick a channel to start watching.",
      `<button class="btn primary" data-action="nav" data-view="channels">Browse channels</button>`,
    );
  }
  const related = allChannels()
    .filter((c) => c.id !== channel.id && c.category === channel.category)
    .slice(0, 4);
  const sourceChips =
    state.playerSources.length > 1
      ? `<div class="chip-row player-sources">
           <span class="hint">Sources:</span>
           ${state.playerSources
             .map((sourceId, index) => {
               const source = channelById(sourceId);
               const active = index === state.playerSourceIndex ? " active" : "";
               const title = source ? ` title="${esc(source.name)}"` : "";
               return `<button class="chip${active}" data-action="player-source" data-index="${index}"${title} aria-pressed="${index === state.playerSourceIndex}" aria-label="Play Link ${index + 1}${source ? `: ${esc(source.name)}` : ""}">Link ${index + 1}</button>`;
             })
             .join("")}
         </div>`
      : "";
  const failoverNote = state.playerFailoverNote
    ? `<p class="form-msg ok">${esc(state.playerFailoverNote)}</p>`
    : "";
  const isQuick = state.quickChannel?.id === channel.id;
  const sourceNote = isQuick
    ? "Quick-opened by you and not saved. Use “Save as channel” to keep it."
    : channel.source === "demo"
      ? "This is a public demo/test stream published for player testing."
      : "This stream was added by you and is stored only on this device.";
  const speedOptions = PLAYBACK_RATES.map((rate) => {
    const selected = state.settings.playbackRate === rate ? "selected" : "";
    return `<option value="${rate}" ${selected}>${rate}×</option>`;
  }).join("");
  const resizeLabel =
    RESIZE_MODES.find((entry) => entry.mode === state.settings.resizeMode)
      ?.label ?? "Fit";

  return `
    <div class="player-head">
      <button class="btn" data-action="nav" data-view="channels">${icon("back")} Channels</button>
      <div class="player-title">${esc(channel.name)}</div>
      <span class="pill">${esc(channel.category)}</span>
      ${
        isQuick
          ? '<span class="pill upcoming" id="player-source-pill">Quick open · not saved</span>'
          : channel.source === "demo"
            ? '<span class="pill demo">Demo stream</span>'
            : '<span class="pill upcoming">Your stream</span>'
      }
      ${isQuick ? "" : favChannelBtn(channel)}
    </div>
    <div class="player-wrap" id="player-wrap">
      <video id="player-video" class="resize-${state.settings.resizeMode}" controls playsinline aria-label="Video player: ${esc(channel.name)}"></video>
      <div class="player-overlay" id="player-overlay" aria-live="polite"></div>
    </div>
    <div class="player-bar">
      <button class="btn" data-action="player-toggle" id="player-toggle-btn">${icon("pause")} Pause</button>
      <button class="btn" data-action="player-mute" id="player-mute-btn">${icon("volume")} Unmute</button>
      <label class="hint" for="quality-select">Quality</label>
      <select id="quality-select" disabled aria-label="Playback quality">
        <option value="-1">Auto</option>
      </select>
      <label class="hint" for="speed-select">Speed</label>
      <select id="speed-select" aria-label="Playback speed">${speedOptions}</select>
      <span id="audio-track-wrap" hidden>
        <label class="hint" for="audio-track-select">Audio</label>
        <select id="audio-track-select" aria-label="Audio track"></select>
      </span>
      <span id="subtitle-track-wrap" hidden>
        <label class="hint" for="subtitle-track-select">Subtitles</label>
        <select id="subtitle-track-select" aria-label="Subtitle track"></select>
      </span>
      <button class="btn" data-action="player-resize" id="player-resize-btn"
        aria-label="Resize mode: ${resizeLabel}. Activate to change."
        title="Resize mode (R)">${icon("resize")} ${resizeLabel}</button>
      <button class="btn" data-action="player-ontop" id="player-ontop-btn"
        aria-pressed="${alwaysOnTop}" title="Keep this window on top of others (T)">${icon("pin")} Mini-player</button>
      ${
        isQuick
          ? `<button class="btn" data-action="player-save-quick" id="player-save-quick-btn">${icon("plus")} Save as channel</button>`
          : ""
      }
      <span class="spacer"></span>
      <button class="btn" data-action="player-fullscreen">${icon("maximize")} Fullscreen</button>
    </div>
    ${sourceChips}
    ${failoverNote}
    <p class="hint player-keys">
      Keys: <kbd>Space</kbd> play/pause · <kbd>F</kbd> fullscreen ·
      <kbd>M</kbd> mute · <kbd>←</kbd><kbd>→</kbd> seek 10s ·
      <kbd>↑</kbd><kbd>↓</kbd> volume · <kbd>&lt;</kbd><kbd>&gt;</kbd> speed ·
      <kbd>R</kbd> resize · <kbd>T</kbd> mini-player · <kbd>Esc</kbd> back
    </p>
    <p class="now-playing">
      ${esc(channel.description)}<br />
      Source: ${esc(streamHost(channel.streamUrl))} · ${esc(sourceNote)}
      If a stream you added will not play, the host may block cross-origin
      playback or require headers this player does not send.
    </p>
    ${
      related.length > 0
        ? `<section class="section">${sectionHead("Related channels", `More in ${channel.category}`)}<div class="channel-grid">${related.map(channelCard).join("")}</div></section>`
        : ""
    }`;
}

/* ------------------------------------------------------------------ */
/* Rendering                                                           */
/* ------------------------------------------------------------------ */

function renderNav(): void {
  const liveCount = liveMatches().length;
  navEl.innerHTML = NAV_ITEMS.map((item) => {
    const active =
      state.view === item.view ||
      (state.view === "player" && item.view === "channels")
        ? " active"
        : "";
    const badge =
      item.view === "live" && liveCount > 0
        ? `<span class="nav-badge">${liveCount}</span>`
        : "";
    const current = active ? ' aria-current="page"' : "";
    return `<button class="nav-btn${active}" data-action="nav" data-view="${item.view}"${current}>${icon(item.icon)}<span>${item.label}</span>${badge}</button>`;
  }).join("");
}

function renderTopbar(): void {
  const titleEl = document.getElementById("page-title");
  const subEl = document.getElementById("page-sub");
  if (!titleEl || !subEl) return;
  if (state.view === "player" && state.playerChannelId) {
    const channel = channelById(state.playerChannelId);
    titleEl.textContent = channel ? channel.name : "Player";
    subEl.textContent = "HLS playback";
    return;
  }
  const meta = VIEW_TITLES[state.view];
  titleEl.textContent = meta.title;
  subEl.textContent = meta.sub;
}

function renderView(preserveScroll = false): void {
  const scrollTop = viewEl.scrollTop;
  switch (state.view) {
    case "home":
      viewEl.innerHTML = homeView();
      break;
    case "live":
      viewEl.innerHTML = liveView();
      break;
    case "fixtures":
      viewEl.innerHTML = fixturesView();
      break;
    case "channels":
      viewEl.innerHTML = channelsView();
      break;
    case "favourites":
      viewEl.innerHTML = favouritesView();
      break;
    case "search":
      viewEl.innerHTML = searchView();
      break;
    case "settings":
      viewEl.innerHTML = settingsView();
      break;
    case "player":
      viewEl.innerHTML = playerView();
      setupPlayer();
      break;
  }
  if (preserveScroll) viewEl.scrollTop = scrollTop;
}

function render(): void {
  renderNav();
  renderTopbar();
  renderView();
}

function setView(view: View): void {
  if (view !== "player") destroyPlayer();
  state.view = view;
  pendingConfirm = null;
  render();
  viewEl.scrollTop = 0;
}

function openPlayer(channelId: string, sources: string[] = [channelId]): void {
  const validSources = sources.filter((id) => channelById(id) !== undefined);
  state.playerSources = validSources.includes(channelId)
    ? validSources
    : [channelId];
  state.playerSourceIndex = state.playerSources.indexOf(channelId);
  state.playerChannelId = channelId;
  state.playerFailoverNote = null;
  failoverTried = new Set([state.playerSourceIndex]);
  playerError = null;
  state.view = "player";
  pendingConfirm = null;
  render();
  viewEl.scrollTop = 0;
}

function switchPlayerSource(index: number, note: string | null): void {
  const channelId = state.playerSources[index];
  if (!channelId || !channelById(channelId)) {
    toast("That source is no longer available.");
    return;
  }
  state.playerSourceIndex = index;
  state.playerChannelId = channelId;
  state.playerFailoverNote = note;
  playerError = null;
  const scrollTop = viewEl.scrollTop;
  render();
  viewEl.scrollTop = scrollTop;
}

/**
 * After a fatal playback error, move to the next untried "Link N" source.
 * Each source is tried at most once until the user picks one manually.
 * Returns false when there is nothing left to fail over to.
 */
function tryPlayerFailover(): boolean {
  const total = state.playerSources.length;
  if (total < 2) return false;
  for (let step = 1; step <= total; step += 1) {
    const index = (state.playerSourceIndex + step) % total;
    if (failoverTried.has(index)) continue;
    const channelId = state.playerSources[index];
    if (!channelId || !channelById(channelId)) continue;
    failoverTried.add(index);
    const fromIndex = state.playerSourceIndex;
    const note =
      `Link ${fromIndex + 1} failed, so playback switched ` +
      `to Link ${index + 1} automatically.`;
    toast(note);
    // Defer out of the hls.js error callback: switching destroys the
    // current Hls instance, which should not happen mid-callback.
    window.setTimeout(() => {
      if (state.view === "player" && state.playerSourceIndex === fromIndex) {
        switchPlayerSource(index, note);
      }
    }, 0);
    return true;
  }
  return false;
}

/* ------------------------------------------------------------------ */
/* HLS player                                                          */
/* ------------------------------------------------------------------ */

function destroyPlayer(): void {
  if (hls) {
    hls.destroy();
    hls = null;
  }
  const video = document.getElementById("player-video") as HTMLVideoElement | null;
  if (video) {
    video.pause();
    video.removeAttribute("src");
    video.load();
  }
}

function showPlayerOverlay(html: string): void {
  const overlay = document.getElementById("player-overlay");
  if (!overlay) return;
  overlay.innerHTML = html;
  overlay.classList.add("show");
}

function hidePlayerOverlay(): void {
  const overlay = document.getElementById("player-overlay");
  if (!overlay) return;
  overlay.classList.remove("show");
  overlay.innerHTML = "";
}

function showPlayerLoading(): void {
  if (playerError) return;
  showPlayerOverlay(
    `<div class="box"><div class="spinner"></div><p>Loading stream…</p></div>`,
  );
}

function showPlayerError(message: string): void {
  playerError = message;
  showPlayerOverlay(
    `<div class="box" role="alert">
       <h3>Stream could not be played</h3>
       <p>${esc(message)}</p>
       <button class="btn primary" data-action="player-retry">${icon("refresh")} Retry</button>
       <button class="btn" data-action="nav" data-view="channels">Back to channels</button>
     </div>`,
  );
}

function showPlayerNote(message: string): void {
  if (playerError) return;
  showPlayerOverlay(
    `<div class="box"><div class="spinner"></div><p>${esc(message)}</p></div>`,
  );
}

function syncPlayerButtons(): void {
  const video = document.getElementById("player-video") as HTMLVideoElement | null;
  const toggleBtn = document.getElementById("player-toggle-btn");
  const muteBtn = document.getElementById("player-mute-btn");
  if (video && toggleBtn) {
    toggleBtn.innerHTML = video.paused
      ? `${icon("play")} Play`
      : `${icon("pause")} Pause`;
  }
  if (video && muteBtn) {
    muteBtn.innerHTML = video.muted
      ? `${icon("volume")} Unmute`
      : `${icon("volume")} Mute`;
  }
}

function populateQualityLevels(): void {
  const select = document.getElementById("quality-select") as HTMLSelectElement | null;
  if (!select || !hls) return;
  const levels = hls.levels;
  if (levels.length <= 1) {
    select.innerHTML = '<option value="-1">Auto</option>';
    select.disabled = true;
    return;
  }
  const options = levels
    .map((level, index) => {
      const label = level.height
        ? `${level.height}p`
        : `${Math.round(level.bitrate / 1000)} kbps`;
      return `<option value="${index}">${esc(label)}</option>`;
    })
    .join("");
  select.innerHTML = `<option value="-1">Auto</option>${options}`;
  select.disabled = false;
}

/**
 * Apply the Settings quality cap to hls.js automatic level selection:
 * cap at the highest rendition no taller than maxHeight (or the lowest
 * rendition when every rendition is taller than the cap).
 */
function applyQualityCap(): void {
  if (!hls) return;
  const maxHeight = state.settings.maxHeight;
  if (maxHeight <= 0) {
    hls.autoLevelCapping = -1;
    return;
  }
  let cap = -1;
  let capHeight = 0;
  let lowest = -1;
  let lowestHeight = Number.POSITIVE_INFINITY;
  hls.levels.forEach((level, index) => {
    if (!level.height) return;
    if (level.height <= maxHeight && level.height > capHeight) {
      cap = index;
      capHeight = level.height;
    }
    if (level.height < lowestHeight) {
      lowest = index;
      lowestHeight = level.height;
    }
  });
  hls.autoLevelCapping = cap >= 0 ? cap : lowest;
}

function applyPlaybackRate(): void {
  const video = playerVideo();
  if (video) video.playbackRate = state.settings.playbackRate;
}

function setPlaybackRate(rate: number): void {
  if (!PLAYBACK_RATES.includes(rate)) return;
  state.settings.playbackRate = rate;
  applyPlaybackRate();
  const select = document.getElementById(
    "speed-select",
  ) as HTMLSelectElement | null;
  if (select) select.value = String(rate);
  void saveSettings();
  toast(`Speed ${rate}×`);
}

function stepPlaybackRate(direction: 1 | -1): void {
  const index = PLAYBACK_RATES.indexOf(state.settings.playbackRate);
  const next = Math.min(
    PLAYBACK_RATES.length - 1,
    Math.max(0, (index < 0 ? PLAYBACK_RATES.indexOf(1) : index) + direction),
  );
  setPlaybackRate(PLAYBACK_RATES[next]);
}

function cycleResizeMode(): void {
  const index = RESIZE_MODES.findIndex(
    (entry) => entry.mode === state.settings.resizeMode,
  );
  const next = RESIZE_MODES[(index + 1) % RESIZE_MODES.length];
  state.settings.resizeMode = next.mode;
  const video = playerVideo();
  if (video) video.className = `resize-${next.mode}`;
  const button = document.getElementById("player-resize-btn");
  if (button) {
    button.innerHTML = `${icon("resize")} ${next.label}`;
    button.setAttribute(
      "aria-label",
      `Resize mode: ${next.label}. Activate to change.`,
    );
  }
  void saveSettings();
  toast(`Resize: ${next.label}`);
}

/** Mini-player: pin the app window above other windows (Tauri only). */
async function toggleAlwaysOnTop(): Promise<void> {
  if (!isTauri()) {
    toast("Mini-player (always on top) is only available in the desktop app.");
    return;
  }
  const next = !alwaysOnTop;
  try {
    await getCurrentWindow().setAlwaysOnTop(next);
    alwaysOnTop = next;
    const button = document.getElementById("player-ontop-btn");
    if (button) button.setAttribute("aria-pressed", String(alwaysOnTop));
    toast(
      alwaysOnTop
        ? "Mini-player on: window stays on top."
        : "Mini-player off.",
    );
  } catch {
    toast("The system would not let CricDesk stay on top.");
  }
}

/* Audio / subtitle tracks (hls.js). Native-HLS webviews expose no
 * standard track list, so the selects simply stay hidden there. */

interface TrackLike {
  name: string;
  lang?: string;
}

function trackLabel(track: TrackLike, index: number, kind: string): string {
  const name = track.name?.trim();
  if (name) return track.lang ? `${name} (${track.lang})` : name;
  return track.lang ? track.lang : `${kind} ${index + 1}`;
}

/** Stable preference key for a track: language when present, else name. */
function trackKey(track: TrackLike): string {
  return (track.lang || track.name || "").trim();
}

function trackMatchesPreference(track: TrackLike, preference: string): boolean {
  const pref = preference.trim().toLowerCase();
  if (!pref) return false;
  const lang = (track.lang ?? "").trim().toLowerCase();
  const name = (track.name ?? "").trim().toLowerCase();
  return (
    name === pref ||
    lang === pref ||
    lang.startsWith(`${pref}-`) ||
    pref.startsWith(`${lang}-`)
  );
}

/** Re-apply the saved audio/subtitle preference to a fresh stream. */
function applyTrackPreferences(): void {
  if (!hls) return;
  const audioPref = state.settings.preferredAudioLang;
  if (audioPref && hls.audioTracks.length > 1) {
    const index = hls.audioTracks.findIndex((track) =>
      trackMatchesPreference(track, audioPref),
    );
    if (index >= 0 && index !== hls.audioTrack) hls.audioTrack = index;
  }
  const subtitlePref = state.settings.preferredSubtitleLang;
  if (subtitlePref === "off") {
    hls.subtitleDisplay = false;
  } else if (subtitlePref && hls.subtitleTracks.length > 0) {
    const index = hls.subtitleTracks.findIndex((track) =>
      trackMatchesPreference(track, subtitlePref),
    );
    if (index >= 0) {
      if (index !== hls.subtitleTrack) hls.subtitleTrack = index;
      hls.subtitleDisplay = true;
    }
  }
}

/** Show/populate the track selects; hidden when the stream has no choice. */
function populateTrackSelects(): void {
  const audioWrap = document.getElementById("audio-track-wrap");
  const audioSelect = document.getElementById(
    "audio-track-select",
  ) as HTMLSelectElement | null;
  const subtitleWrap = document.getElementById("subtitle-track-wrap");
  const subtitleSelect = document.getElementById(
    "subtitle-track-select",
  ) as HTMLSelectElement | null;
  if (!audioWrap || !audioSelect || !subtitleWrap || !subtitleSelect) return;

  const audioTracks = hls?.audioTracks ?? [];
  audioWrap.hidden = audioTracks.length <= 1;
  if (audioTracks.length > 1 && hls) {
    audioSelect.innerHTML = audioTracks
      .map(
        (track, index) =>
          `<option value="${index}">${esc(trackLabel(track, index, "Audio"))}</option>`,
      )
      .join("");
    audioSelect.value = String(hls.audioTrack);
  }

  const subtitleTracks = hls?.subtitleTracks ?? [];
  subtitleWrap.hidden = subtitleTracks.length === 0;
  if (subtitleTracks.length > 0 && hls) {
    subtitleSelect.innerHTML =
      '<option value="-1">Off</option>' +
      subtitleTracks
        .map(
          (track, index) =>
            `<option value="${index}">${esc(trackLabel(track, index, "Subtitles"))}</option>`,
        )
        .join("");
    subtitleSelect.value = hls.subtitleDisplay
      ? String(hls.subtitleTrack)
      : "-1";
  }
}

function setupPlayer(): void {
  const channel = state.playerChannelId
    ? channelById(state.playerChannelId)
    : undefined;
  const video = document.getElementById("player-video") as HTMLVideoElement | null;
  if (!channel || !video) return;

  destroyPlayer();
  playerError = null;
  video.muted = state.settings.startMuted;
  video.playbackRate = state.settings.playbackRate;
  showPlayerLoading();
  syncPlayerButtons();

  video.addEventListener("waiting", showPlayerLoading);
  video.addEventListener("playing", () => {
    playerError = null;
    hidePlayerOverlay();
    syncPlayerButtons();
  });
  video.addEventListener("pause", syncPlayerButtons);
  video.addEventListener("play", syncPlayerButtons);
  video.addEventListener("volumechange", syncPlayerButtons);

  const maybePlay = (): void => {
    if (!state.settings.autoplay) {
      hidePlayerOverlay();
      syncPlayerButtons();
      return;
    }
    video.play().catch(() => {
      // Autoplay was blocked (usually because sound is on): offer a tap.
      showPlayerOverlay(
        `<div class="box">
           <h3>Ready to play</h3>
           <p>Your system blocked autoplay for this stream.</p>
           <button class="btn primary" data-action="player-toggle">${icon("play")} Play</button>
         </div>`,
      );
      syncPlayerButtons();
    });
  };

  if (Hls.isSupported()) {
    // Bounded in-place recovery before giving up on this source:
    // network errors retry loading with backoff, media errors try the
    // documented recoverMediaError / swapAudioCodec sequence. Only
    // when those are exhausted do we fail over to the next Link.
    let networkRetries = 0;
    let mediaRecoveries = 0;
    let retryTimer: number | undefined;
    const player = new Hls({
      enableWorker: true,
      backBufferLength: 30,
    });
    hls = player;
    player.loadSource(channel.streamUrl);
    player.attachMedia(video);
    player.on(Hls.Events.MANIFEST_PARSED, () => {
      populateQualityLevels();
      applyQualityCap();
      applyTrackPreferences();
      populateTrackSelects();
      applyPlaybackRate();
      maybePlay();
    });
    player.on(Hls.Events.AUDIO_TRACKS_UPDATED, () => {
      if (hls !== player) return;
      applyTrackPreferences();
      populateTrackSelects();
    });
    player.on(Hls.Events.SUBTITLE_TRACKS_UPDATED, () => {
      if (hls !== player) return;
      applyTrackPreferences();
      populateTrackSelects();
    });
    player.on(Hls.Events.AUDIO_TRACK_SWITCHED, () => {
      if (hls === player) populateTrackSelects();
    });
    player.on(Hls.Events.SUBTITLE_TRACK_SWITCH, () => {
      if (hls === player) populateTrackSelects();
    });
    player.on(Hls.Events.LEVEL_SWITCHED, () => {
      applyQualityCap();
    });
    player.on(Hls.Events.FRAG_LOADED, () => {
      // Playback is healthy again; future hiccups get a fresh budget.
      networkRetries = 0;
      mediaRecoveries = 0;
    });
    player.on(Hls.Events.ERROR, (_event, data) => {
      if (!data.fatal || hls !== player) return;
      if (data.type === Hls.ErrorTypes.NETWORK_ERROR && networkRetries < 3) {
        networkRetries += 1;
        const delayMs = 1000 * 2 ** (networkRetries - 1);
        showPlayerNote(
          `Connection problem — reconnecting (attempt ${networkRetries} of 3)…`,
        );
        window.clearTimeout(retryTimer);
        retryTimer = window.setTimeout(() => {
          if (hls === player && state.view === "player") player.startLoad();
        }, delayMs);
        return;
      }
      if (data.type === Hls.ErrorTypes.MEDIA_ERROR && mediaRecoveries < 2) {
        mediaRecoveries += 1;
        showPlayerNote("Recovering playback…");
        if (mediaRecoveries === 2) player.swapAudioCodec();
        player.recoverMediaError();
        return;
      }
      window.clearTimeout(retryTimer);
      if (tryPlayerFailover()) return;
      const linksNote =
        state.playerSources.length > 1
          ? ` All ${state.playerSources.length} links were tried.`
          : "";
      showPlayerError(
        (data.type === Hls.ErrorTypes.MEDIA_ERROR
          ? "This stream uses a format or codec the player could not decode. " +
            "Try another link or channel."
          : "The stream host could not be reached, or it blocks playback from " +
            "apps like this one (CORS / hotlink protection). Check your " +
            "connection, then retry. Demo streams and playlists you control " +
            "should play fine.") + linksNote,
      );
    });
  } else if (video.canPlayType("application/vnd.apple.mpegurl")) {
    // Native HLS (Safari / macOS WKWebView).
    video.src = channel.streamUrl;
    video.addEventListener("loadedmetadata", maybePlay, { once: true });
    video.addEventListener(
      "error",
      () => {
        if (!tryPlayerFailover()) {
          showPlayerError("The native player could not load this stream.");
        }
      },
      { once: true },
    );
  } else {
    showPlayerError("HLS playback is not supported in this webview.");
  }
}

/* ------------------------------------------------------------------ */
/* Actions                                                             */
/* ------------------------------------------------------------------ */

function refreshFavButtons(action: string, id: string, active: boolean): void {
  document
    .querySelectorAll<HTMLElement>(`[data-action="${action}"]`)
    .forEach((el) => {
      if (el.dataset.id === id) {
        el.classList.toggle("active", active);
        el.setAttribute("aria-pressed", String(active));
      }
    });
}

async function toggleFavChannel(id: string): Promise<void> {
  const index = state.favourites.channelIds.indexOf(id);
  if (index >= 0) {
    state.favourites.channelIds.splice(index, 1);
  } else {
    state.favourites.channelIds.push(id);
  }
  await saveFavourites();
  if (state.view === "player") {
    // Do not re-render: that would restart the stream.
    refreshFavButtons("toggle-fav-channel", id, isFavChannel(id));
  } else {
    renderView(true);
  }
  renderNav();
}

async function toggleFavMatch(id: string): Promise<void> {
  const index = state.favourites.matchIds.indexOf(id);
  if (index >= 0) {
    state.favourites.matchIds.splice(index, 1);
  } else {
    state.favourites.matchIds.push(id);
  }
  await saveFavourites();
  renderView(true);
  renderNav();
}

async function removeUserChannel(id: string, cardEl: HTMLElement | null): Promise<void> {
  state.userChannels = state.userChannels.filter((c) => c.id !== id);
  state.favourites.channelIds = state.favourites.channelIds.filter(
    (favId) => favId !== id,
  );
  await saveUserChannels();
  await saveFavourites();
  toast("Channel removed.");
  if (state.view === "player" && cardEl) {
    cardEl.remove();
  } else {
    render();
  }
}

async function refreshMatches(manual = false): Promise<void> {
  const refreshBtn = document.getElementById(
    "refresh-btn",
  ) as HTMLButtonElement | null;
  if (manual && refreshBtn) {
    refreshBtn.disabled = true;
    refreshBtn.setAttribute("aria-busy", "true");
  }
  try {
    state.matches = await invokeOr<Match[]>("get_matches", {}, () => state.matches);
  } finally {
    if (refreshBtn) {
      refreshBtn.disabled = false;
      refreshBtn.removeAttribute("aria-busy");
    }
  }
  if (
    state.view === "home" ||
    state.view === "live" ||
    state.view === "fixtures" ||
    state.view === "favourites" ||
    state.view === "search"
  ) {
    renderView(true);
  }
  renderNav();
  if (manual) toast("Scores refreshed.");
}

function startRefreshTimer(): void {
  window.clearInterval(refreshTimer);
  refreshTimer = window.setInterval(() => {
    void refreshMatches();
  }, state.settings.refreshSeconds * 1000);
}

function setFormMessage(id: string, kind: "ok" | "error", text: string): void {
  const el = document.getElementById(id);
  if (!el) return;
  el.className = `form-msg ${kind}`;
  el.textContent = text;
}

/** Turn a backend import failure into an actionable sentence. Backend
 * messages never contain the playlist URL or Xtream password. */
function friendlyImportError(error: Error, what: string): string {
  const raw = error.message;
  const lower = raw.toLowerCase();
  if (lower.includes("timed out") || lower.includes("too long")) {
    return `${what} timed out. Check your internet connection and that the server is up, then try again.`;
  }
  if (lower.includes("could not connect")) {
    return `${what} could not connect. Check the address (host and port) and your internet connection.`;
  }
  if (lower.includes("401") || lower.includes("403") || lower.includes("refused")) {
    return `${what} was refused by the server. ${raw}`;
  }
  if (lower.includes("no playable") || lower.includes("web page")) {
    return `${what} downloaded, but it is not a usable playlist: ${raw}`;
  }
  return `${what} failed: ${raw}`;
}

/** Disable a form while its import runs, with a spinner on the button. */
function setFormBusy(
  formId: string,
  submitId: string,
  busy: boolean,
  busyLabel: string,
  idleHtml: string,
): void {
  const form = document.getElementById(formId) as HTMLFormElement | null;
  if (form) {
    form.setAttribute("aria-busy", String(busy));
    form
      .querySelectorAll<HTMLInputElement | HTMLButtonElement>("input, button")
      .forEach((el) => {
        el.disabled = busy;
      });
  }
  const submitBtn = document.getElementById(submitId);
  if (submitBtn) {
    submitBtn.innerHTML = busy
      ? `<span class="spinner small" aria-hidden="true"></span> ${esc(busyLabel)}`
      : idleHtml;
  }
}

async function mergeImportedChannels(
  imported: Channel[],
): Promise<{ fresh: number; skipped: number }> {
  const existingUrls = new Set(allChannels().map((c) => c.streamUrl));
  const fresh = imported.filter((c) => !existingUrls.has(c.streamUrl));
  const skipped = imported.length - fresh.length;
  state.userChannels = [...fresh, ...state.userChannels];
  await saveUserChannels();
  state.selectedCategory = "All";
  return { fresh: fresh.length, skipped };
}

function importedMessage(fresh: number, skipped: number): string {
  if (fresh === 0 && skipped > 0) {
    return `Nothing new to import — all ${skipped} channel(s) are already in your list.`;
  }
  return (
    `Imported ${fresh} channel(s)` +
    (skipped > 0 ? `, skipped ${skipped} duplicate(s).` : ".")
  );
}

async function importPlaylist(url: string): Promise<void> {
  state.lastPlaylistUrl = url;
  if (!isTauri()) {
    throw new Error(
      "Playlist import runs in the desktop app (browsers block cross-origin " +
        "playlist downloads). In this preview, add a single stream instead.",
    );
  }
  let imported: Channel[];
  try {
    imported = await invoke<Channel[]>("fetch_playlist", { url });
  } catch (error) {
    throw new Error(typeof error === "string" ? error : "Playlist import failed.");
  }
  const { fresh, skipped } = await mergeImportedChannels(imported);
  state.importMessage = { kind: "ok", text: importedMessage(fresh, skipped) };
  render();
  toast(`Imported ${fresh} channel(s).`);
}

async function importXtream(
  server: string,
  username: string,
  password: string,
): Promise<void> {
  if (!isTauri()) {
    throw new Error(
      "Xtream login runs in the desktop app (browsers block cross-origin " +
        "playlist downloads). In this preview, add a single stream instead.",
    );
  }
  let imported: Channel[];
  try {
    // The password goes to the Rust command for this one request only; it
    // is never kept in state or persisted.
    imported = await invoke<Channel[]>("fetch_xtream_playlist", {
      server,
      username,
      password,
    });
  } catch (error) {
    throw new Error(typeof error === "string" ? error : "Xtream import failed.");
  }
  const { fresh, skipped } = await mergeImportedChannels(imported);
  state.xtreamMessage = { kind: "ok", text: importedMessage(fresh, skipped) };
  render();
  toast(`Imported ${fresh} channel(s).`);
}

/**
 * The single-stream form doubles as quick-open: `play` opens the player
 * immediately, `save` keeps it as a channel. Play-without-save keeps an
 * ephemeral quick channel that only the player can see (it can still be
 * saved from the player). Re-entering an existing URL just opens it.
 */
async function addDirectChannel(
  name: string,
  category: string,
  url: string,
  save: boolean,
  play: boolean,
): Promise<void> {
  const existing = allChannels().find((c) => c.streamUrl === url);
  if (existing) {
    if (play) {
      openPlayer(existing.id);
      toast(`Already in your channels — playing “${existing.name}”.`);
      return;
    }
    throw new Error("That stream URL is already in your channels.");
  }
  const channel: Channel = {
    id: `${save ? "user" : "quick"}-${crypto.randomUUID()}`,
    name,
    category: category || "My Streams",
    streamUrl: url,
    source: "user",
    description: save
      ? "Stream added by you."
      : "Quick-opened stream (not saved).",
    logoUrl: null,
  };
  if (save) {
    state.userChannels = [channel, ...state.userChannels];
    await saveUserChannels();
    state.selectedCategory = "All";
  }
  if (play) {
    if (!save) state.quickChannel = channel;
    openPlayer(channel.id);
    toast(
      save ? `Playing “${name}”.` : `Playing “${name}” (not saved).`,
    );
    return;
  }
  const notHls = !/\.m3u8($|\?)/i.test(url);
  state.directMessage = {
    kind: "ok",
    text:
      `Added “${name}”.` +
      (notHls
        ? " Note: the URL does not end in .m3u8 — if it is not an HLS stream it may not play."
        : ""),
  };
  render();
  toast(`Added “${name}”.`);
}

/** Promote the ephemeral quick-open stream to a saved channel, in place
 * (no re-render, so playback is not interrupted). */
async function saveQuickChannel(): Promise<void> {
  const channel = state.quickChannel;
  if (!channel) return;
  channel.description = "Stream added by you.";
  state.userChannels = [channel, ...state.userChannels];
  state.quickChannel = null;
  await saveUserChannels();
  document.getElementById("player-save-quick-btn")?.remove();
  const pill = document.getElementById("player-source-pill");
  if (pill) pill.textContent = "Your stream";
  toast(`Saved “${channel.name}” to your channels.`);
}

function validHttpUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return url.protocol === "http:" || url.protocol === "https:";
  } catch {
    return false;
  }
}

/* ------------------------------------------------------------------ */
/* Event wiring                                                        */
/* ------------------------------------------------------------------ */

document.addEventListener("click", (event) => {
  // Which direct-form submit button was pressed (both submit the form).
  const submitBtn = (event.target as HTMLElement).closest<HTMLElement>(
    "#direct-play-btn, #direct-add-btn",
  );
  if (submitBtn) {
    directIntent = submitBtn.id === "direct-play-btn" ? "play" : "add";
  }
  const target = (event.target as HTMLElement).closest<HTMLElement>("[data-action]");
  if (!target) return;
  const action = target.dataset.action ?? "";
  const id = target.dataset.id ?? "";

  switch (action) {
    case "nav": {
      const view = target.dataset.view as View | undefined;
      if (view) setView(view);
      break;
    }
    case "open-channel":
      if (id) openPlayer(id);
      break;
    case "watch-match": {
      const match = matchById(id);
      const channelId = match?.channelIds[0];
      if (match && channelId) {
        openPlayer(channelId, match.channelIds);
        toast("Playing a legal demo test stream (sample match).");
      }
      break;
    }
    case "player-source": {
      const index = Number(target.dataset.index ?? "-1");
      if (index >= 0 && index !== state.playerSourceIndex) {
        // A manual pick resets automatic failover for the other links.
        failoverTried = new Set([index]);
        switchPlayerSource(index, null);
      }
      break;
    }
    case "toggle-fav-channel":
      void toggleFavChannel(id);
      break;
    case "toggle-fav-match":
      void toggleFavMatch(id);
      break;
    case "remove-channel":
      void removeUserChannel(id, target.closest("article"));
      break;
    case "category":
      state.selectedCategory = target.dataset.category ?? "All";
      renderView(true);
      break;
    case "fixture-filter":
      state.fixtureFilter =
        (target.dataset.filter as FixtureFilter | undefined) ?? "all";
      renderView(true);
      break;
    case "clear-search": {
      state.searchQuery = "";
      const input = document.getElementById("search-input") as HTMLInputElement | null;
      if (input) {
        input.value = "";
        input.focus();
      }
      renderView();
      break;
    }
    case "search-suggestion": {
      const query = target.dataset.query ?? "";
      state.searchQuery = query;
      const input = document.getElementById("search-input") as HTMLInputElement | null;
      if (input) input.value = query;
      renderView();
      break;
    }
    case "refresh":
      void refreshMatches(true);
      break;
    case "clear-favourites":
      if (pendingConfirm !== action) {
        pendingConfirm = action;
        renderView(true);
      } else {
        pendingConfirm = null;
        state.favourites = { channelIds: [], matchIds: [] };
        void saveFavourites().then(() => {
          render();
          toast("Favourites cleared.");
        });
      }
      break;
    case "clear-user-channels":
      if (pendingConfirm !== action) {
        pendingConfirm = action;
        renderView(true);
      } else {
        pendingConfirm = null;
        const removedIds = new Set(state.userChannels.map((c) => c.id));
        state.userChannels = [];
        state.favourites.channelIds = state.favourites.channelIds.filter(
          (favId) => !removedIds.has(favId),
        );
        void Promise.all([saveUserChannels(), saveFavourites()]).then(() => {
          render();
          toast("Your channels were removed.");
        });
      }
      break;
    case "player-toggle": {
      const video = document.getElementById("player-video") as HTMLVideoElement | null;
      if (!video) break;
      if (video.paused) {
        hidePlayerOverlay();
        void video.play().catch(() => undefined);
      } else {
        video.pause();
      }
      syncPlayerButtons();
      break;
    }
    case "player-mute": {
      const video = document.getElementById("player-video") as HTMLVideoElement | null;
      if (video) {
        video.muted = !video.muted;
        syncPlayerButtons();
      }
      break;
    }
    case "player-fullscreen":
      toggleFullscreen();
      break;
    case "player-resize":
      cycleResizeMode();
      break;
    case "player-ontop":
      void toggleAlwaysOnTop();
      break;
    case "player-save-quick":
      void saveQuickChannel();
      break;
    case "player-retry":
      playerError = null;
      failoverTried = new Set([state.playerSourceIndex]);
      state.playerFailoverNote = null;
      render();
      break;
    default:
      break;
  }
});

document.addEventListener("change", (event) => {
  const target = event.target as HTMLElement;

  if (target.id === "quality-select" && hls) {
    hls.currentLevel = Number((target as HTMLSelectElement).value);
    return;
  }

  if (target.id === "speed-select") {
    setPlaybackRate(Number((target as HTMLSelectElement).value));
    return;
  }

  if (target.id === "audio-track-select" && hls) {
    const index = Number((target as HTMLSelectElement).value);
    const track = hls.audioTracks[index];
    if (track) {
      hls.audioTrack = index;
      state.settings.preferredAudioLang = trackKey(track);
      void saveSettings();
    }
    return;
  }

  if (target.id === "subtitle-track-select" && hls) {
    const index = Number((target as HTMLSelectElement).value);
    if (index < 0) {
      hls.subtitleDisplay = false;
      state.settings.preferredSubtitleLang = "off";
      void saveSettings();
    } else {
      const track = hls.subtitleTracks[index];
      if (track) {
        hls.subtitleTrack = index;
        hls.subtitleDisplay = true;
        state.settings.preferredSubtitleLang = trackKey(track);
        void saveSettings();
      }
    }
    return;
  }

  const settingKey = target.dataset.setting as
    | "autoplay"
    | "startMuted"
    | "compactCards"
    | undefined;
  if (settingKey) {
    state.settings[settingKey] = (target as HTMLInputElement).checked;
    if (settingKey === "compactCards") {
      document.body.classList.toggle("compact", state.settings.compactCards);
    }
    void saveSettings().then(() => toast("Settings saved."));
    return;
  }

  const selectKey = target.dataset.settingSelect as
    | "defaultCategory"
    | "refreshSeconds"
    | "maxHeight"
    | undefined;
  if (selectKey === "defaultCategory") {
    state.settings.defaultCategory = (target as HTMLSelectElement).value;
    void saveSettings().then(() => toast("Settings saved."));
  } else if (selectKey === "refreshSeconds") {
    state.settings.refreshSeconds = Number((target as HTMLSelectElement).value);
    startRefreshTimer();
    void saveSettings().then(() => toast("Settings saved."));
  } else if (selectKey === "maxHeight") {
    const value = Number((target as HTMLSelectElement).value);
    state.settings.maxHeight = ALLOWED_MAX_HEIGHTS.includes(value) ? value : 0;
    void saveSettings().then(() => toast("Settings saved."));
  }
});

document.addEventListener("submit", (event) => {
  const form = event.target as HTMLFormElement;

  if (form.id === "playlist-form") {
    event.preventDefault();
    const data = new FormData(form);
    const url = String(data.get("url") ?? "").trim();
    if (!validHttpUrl(url)) {
      setFormMessage("import-msg", "error", "Enter a valid http(s) playlist URL.");
      return;
    }
    setFormBusy(
      "playlist-form",
      "playlist-submit",
      true,
      "Importing…",
      `${icon("plus")} Import playlist`,
    );
    setFormMessage("import-msg", "ok", "Downloading and parsing playlist…");
    importPlaylist(url).catch((error: Error) => {
      const text = friendlyImportError(error, "Playlist import");
      state.importMessage = { kind: "error", text };
      setFormMessage("import-msg", "error", text);
      setFormBusy(
        "playlist-form",
        "playlist-submit",
        false,
        "",
        `${icon("plus")} Import playlist`,
      );
    });
  }

  if (form.id === "direct-form") {
    event.preventDefault();
    const data = new FormData(form);
    const url = String(data.get("url") ?? "").trim();
    const category = String(data.get("category") ?? "").trim();
    if (!validHttpUrl(url)) {
      setFormMessage("direct-msg", "error", "Enter a valid http(s) stream URL.");
      return;
    }
    const name =
      String(data.get("name") ?? "").trim() || streamHost(url);
    const play = directIntent === "play";
    // "Add channel" always saves; "Play now" honours the checkbox.
    const save = play ? data.get("save") !== null : true;
    addDirectChannel(name, category, url, save, play).catch(
      (error: Error) => {
        state.directMessage = { kind: "error", text: error.message };
        setFormMessage("direct-msg", "error", error.message);
      },
    );
  }

  if (form.id === "xtream-form") {
    event.preventDefault();
    const data = new FormData(form);
    const server = String(data.get("server") ?? "").trim();
    const username = String(data.get("username") ?? "").trim();
    const password = String(data.get("password") ?? "");
    if (!validHttpUrl(server)) {
      setFormMessage(
        "xtream-msg",
        "error",
        "Enter a valid server URL, for example http://example.com:8080.",
      );
      return;
    }
    if (!username || !password) {
      setFormMessage("xtream-msg", "error", "Enter both a username and a password.");
      return;
    }
    setFormBusy(
      "xtream-form",
      "xtream-submit",
      true,
      "Connecting…",
      `${icon("plus")} Import from Xtream`,
    );
    setFormMessage("xtream-msg", "ok", "Signing in and downloading playlist…");
    importXtream(server, username, password).catch((error: Error) => {
      const text = friendlyImportError(error, "Xtream import");
      state.xtreamMessage = { kind: "error", text };
      setFormMessage("xtream-msg", "error", text);
      setFormBusy(
        "xtream-form",
        "xtream-submit",
        false,
        "",
        `${icon("plus")} Import from Xtream`,
      );
      const passwordInput = document.getElementById(
        "xtream-password",
      ) as HTMLInputElement | null;
      if (passwordInput) passwordInput.value = "";
    });
  }
});

const searchInput = document.getElementById("search-input") as HTMLInputElement;
searchInput.addEventListener("input", () => {
  state.searchQuery = searchInput.value;
  if (state.view !== "search") {
    destroyPlayer();
    state.view = "search";
    renderNav();
    renderTopbar();
  }
  renderView();
});

function playerVideo(): HTMLVideoElement | null {
  return document.getElementById("player-video") as HTMLVideoElement | null;
}

function toggleFullscreen(): void {
  if (document.fullscreenElement) {
    document.exitFullscreen().catch(() => undefined);
    return;
  }
  const wrap = document.getElementById("player-wrap");
  if (wrap) {
    wrap.requestFullscreen().catch(() => toast("Fullscreen was blocked."));
  }
}

document.addEventListener("keydown", (event) => {
  const target = event.target as HTMLElement;
  const typing =
    target.tagName === "INPUT" ||
    target.tagName === "TEXTAREA" ||
    target.tagName === "SELECT" ||
    target.isContentEditable;

  // Search focus works from anywhere except while typing elsewhere.
  if (
    (event.key === "/" && !typing) ||
    ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k")
  ) {
    event.preventDefault();
    searchInput.focus();
    searchInput.select();
    return;
  }

  if (
    (event.ctrlKey || event.metaKey) &&
    event.key.toLowerCase() === "o" &&
    target.id !== "direct-url"
  ) {
    event.preventDefault();
    setView("channels");
    document.getElementById("direct-url")?.focus();
    return;
  }

  if (event.key === "Escape") {
    if (document.fullscreenElement) return; // Browser exits fullscreen.
    if (target === searchInput && searchInput.value) {
      searchInput.value = "";
      state.searchQuery = "";
      if (state.view === "search") renderView();
      return;
    }
    if (typing) {
      target.blur();
      return;
    }
    if (state.view === "player") {
      setView("channels");
    }
    return;
  }

  // Player shortcuts. Buttons/selects/video keep their native key
  // behaviour (Space activates a focused button, arrows move in the
  // quality select, native controls handle their own keys).
  if (state.view !== "player" || typing || event.ctrlKey || event.metaKey) {
    return;
  }
  const video = playerVideo();
  if (!video) return;
  const onControl =
    target.tagName === "BUTTON" ||
    target.tagName === "VIDEO" ||
    target.tagName === "A";

  switch (event.key) {
    case " ":
    case "k":
    case "K": {
      if (onControl && event.key === " ") return;
      event.preventDefault();
      if (video.paused) {
        hidePlayerOverlay();
        void video.play().catch(() => undefined);
      } else {
        video.pause();
      }
      syncPlayerButtons();
      break;
    }
    case "f":
    case "F":
      event.preventDefault();
      toggleFullscreen();
      break;
    case "m":
    case "M":
      event.preventDefault();
      video.muted = !video.muted;
      syncPlayerButtons();
      toast(video.muted ? "Muted" : "Unmuted");
      break;
    case "<":
      event.preventDefault();
      stepPlaybackRate(-1);
      break;
    case ">":
      event.preventDefault();
      stepPlaybackRate(1);
      break;
    case "r":
    case "R":
      event.preventDefault();
      cycleResizeMode();
      break;
    case "t":
    case "T":
      event.preventDefault();
      void toggleAlwaysOnTop();
      break;
    case "ArrowLeft":
    case "ArrowRight": {
      if (onControl) return;
      if (!Number.isFinite(video.duration)) return;
      event.preventDefault();
      const delta = event.key === "ArrowRight" ? 10 : -10;
      video.currentTime = Math.min(
        video.duration,
        Math.max(0, video.currentTime + delta),
      );
      break;
    }
    case "ArrowUp":
    case "ArrowDown": {
      if (onControl) return;
      event.preventDefault();
      const delta = event.key === "ArrowUp" ? 0.1 : -0.1;
      video.volume = Math.min(1, Math.max(0, video.volume + delta));
      if (delta > 0) video.muted = false;
      syncPlayerButtons();
      toast(`Volume ${Math.round(video.volume * 100)}%`);
      break;
    }
    default:
      break;
  }
});

/* ------------------------------------------------------------------ */
/* Init                                                                */
/* ------------------------------------------------------------------ */

function updateClock(): void {
  const clockEl = document.getElementById("clock");
  if (!clockEl) return;
  clockEl.textContent = new Date().toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

async function init(): Promise<void> {
  viewEl.innerHTML =
    '<div class="loading-note" role="status"><div class="spinner"></div>' +
    "<p>Loading CricDesk…</p></div>";
  renderNav();
  renderTopbar();
  updateClock();
  window.setInterval(updateClock, 1000);

  const [settings, favourites, userChannels, matches, demoChannels] =
    await Promise.all([
      invokeOr<Settings>("load_settings", {}, () =>
        localLoad("cricdesk.settings", { ...DEFAULT_SETTINGS }),
      ),
      invokeOr<Favourites>("load_favourites", {}, () =>
        localLoad("cricdesk.favourites", { channelIds: [], matchIds: [] }),
      ),
      invokeOr<Channel[]>("load_user_channels", {}, () =>
        localLoad<Channel[]>("cricdesk.userChannels", []),
      ),
      invokeOr<Match[]>("get_matches", {}, () => FALLBACK_MATCHES),
      invokeOr<Channel[]>("get_channels", {}, () => FALLBACK_CHANNELS),
    ]);

  // Validate everything that came off disk before trusting it (this
  // also merges settings over defaults, so files saved by older
  // versions without newer fields such as maxHeight still load).
  state.settings = sanitizeSettings(settings);
  state.favourites = sanitizeFavourites(favourites);
  state.userChannels = sanitizeUserChannels(userChannels);
  state.matches = matches;
  state.demoChannels = demoChannels;
  state.selectedCategory = categories().includes(state.settings.defaultCategory)
    ? state.settings.defaultCategory
    : "All";

  document.body.classList.toggle("compact", state.settings.compactCards);
  render();
  startRefreshTimer();
}

init().catch(() => {
  viewEl.innerHTML = emptyState(
    "CricDesk could not start",
    "Something went wrong while loading local data. Restart the app; your saved channels and favourites are kept on disk.",
  );
});
