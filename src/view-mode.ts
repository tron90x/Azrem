/** Closed view-mode IDs; persisted locally so the user's choice survives restarts. */
export const viewModes = ["simple", "advanced"] as const;
export type ViewMode = typeof viewModes[number];

const STORAGE_KEY = "azrem-view-mode";

export const parseViewMode = (value: unknown): ViewMode =>
  value === "advanced" ? "advanced" : "simple";

function readViewMode(): ViewMode {
  try {
    return parseViewMode(localStorage.getItem(STORAGE_KEY));
  } catch {
    return "simple";
  }
}

let selected: ViewMode = readViewMode();

export const currentViewMode = (): ViewMode => selected;

export const isSimpleView = (): boolean => selected === "simple";

export function applyViewMode(view: ViewMode) {
  selected = view;
  document.documentElement.dataset.view = view;
}

export function saveViewMode(view: ViewMode): boolean {
  applyViewMode(view);
  try {
    localStorage.setItem(STORAGE_KEY, view);
    return true;
  } catch {
    return false;
  }
}

export const SIMPLE_PAGES = new Set(["workspace", "identities", "keyservers"]);

applyViewMode(selected);
