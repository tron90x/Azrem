import type { Messages } from "./i18n";
import { escapeHtml as escape } from "./key-list";

const STORAGE_KEY = "azrem-onboarding-done";

export function isOnboardingDismissed(): boolean {
  try {
    return localStorage.getItem(STORAGE_KEY) === "1";
  } catch {
    return false;
  }
}

export function dismissOnboarding() {
  try {
    localStorage.setItem(STORAGE_KEY, "1");
  } catch {
    // ignore storage errors
  }
}

function stepAnimationSvg(step: number): string {
  if (step === 1) {
    // Public key shared outward + Private key safe inside local shield
    return `<svg class="ob-svg" viewBox="0 0 360 128" width="360" height="128" aria-hidden="true">
      <g class="ob-anim-float">
        <rect x="28" y="28" width="110" height="72" rx="12" class="ob-box"/>
        <circle cx="62" cy="64" r="14" class="ob-accent-stroke" fill="none" stroke-width="2.5"/>
        <path d="M76 64h38m-10 0v9m-12-9v7" class="ob-accent-stroke" fill="none" stroke-width="2.5" stroke-linecap="round"/>
        <text x="83" y="92" text-anchor="middle" class="ob-svg-label">PUBLIC</text>
      </g>
      <path d="M148 64h64" class="ob-flow-line" stroke-width="2.5" stroke-dasharray="6 5" fill="none"/>
      <polygon points="214,64 205,59 205,69" class="ob-accent-fill"/>
      <g class="ob-anim-pulse">
        <path d="M275 24l46 16v28c0 22-18 36-46 44-28-8-46-22-46-44V40z" class="ob-box-strong"/>
        <rect x="263" y="60" width="24" height="18" rx="4" class="ob-accent-fill"/>
        <path d="M268 60v-6a7 7 0 0 1 14 0v6" class="ob-accent-stroke" fill="none" stroke-width="2.5"/>
        <text x="275" y="98" text-anchor="middle" class="ob-svg-label">PRIVATE</text>
      </g>
    </svg>`;
  }
  if (step === 2) {
    // Minting a key identity card with animated fingerprint rings
    return `<svg class="ob-svg" viewBox="0 0 360 128" width="360" height="128" aria-hidden="true">
      <rect x="64" y="20" width="232" height="88" rx="14" class="ob-box-strong"/>
      <circle cx="114" cy="64" r="24" class="ob-ring ob-ring-1" fill="none" stroke-width="2"/>
      <circle cx="114" cy="64" r="16" class="ob-ring ob-ring-2" fill="none" stroke-width="2"/>
      <circle cx="114" cy="64" r="7" class="ob-accent-fill"/>
      <rect x="156" y="42" width="114" height="10" rx="5" class="ob-bar"/>
      <rect x="156" y="60" width="88" height="8" rx="4" class="ob-bar-muted"/>
      <rect x="156" y="76" width="102" height="8" rx="4" class="ob-bar-accent"/>
    </svg>`;
  }
  if (step === 3) {
    // QR verification + Paperkey / Shamir split sheets
    return `<svg class="ob-svg" viewBox="0 0 360 128" width="360" height="128" aria-hidden="true">
      <g class="ob-anim-float">
        <rect x="42" y="24" width="80" height="80" rx="10" class="ob-box"/>
        <rect x="54" y="36" width="18" height="18" rx="2" class="ob-accent-stroke" fill="none" stroke-width="2.5"/>
        <rect x="92" y="36" width="18" height="18" rx="2" class="ob-accent-stroke" fill="none" stroke-width="2.5"/>
        <rect x="54" y="74" width="18" height="18" rx="2" class="ob-accent-stroke" fill="none" stroke-width="2.5"/>
        <rect x="86" y="70" width="8" height="8" class="ob-accent-fill"/>
        <rect x="98" y="82" width="10" height="10" class="ob-accent-fill"/>
      </g>
      <path d="M134 64h46" class="ob-flow-line" stroke-width="2.5" stroke-dasharray="5 4" fill="none"/>
      <g class="ob-anim-pulse">
        <rect x="192" y="26" width="44" height="58" rx="6" class="ob-box"/>
        <rect x="242" y="34" width="44" height="58" rx="6" class="ob-box-strong"/>
        <rect x="292" y="42" width="44" height="58" rx="6" class="ob-box"/>
        <path d="M254 64l7 7 14-14" class="ob-accent-stroke" fill="none" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
      </g>
    </svg>`;
  }
  // Step 4: Plaintext message gliding through lock to sealed verified envelope
  return `<svg class="ob-svg" viewBox="0 0 360 128" width="360" height="128" aria-hidden="true">
    <rect x="24" y="34" width="90" height="60" rx="10" class="ob-box"/>
    <path d="M34 44l35 24 35-24" class="ob-bar-stroke" fill="none" stroke-width="2.2"/>
    <path d="M122 64h112" class="ob-flow-line" stroke-width="2.5" stroke-dasharray="6 5" fill="none"/>
    <circle cx="178" cy="64" r="22" class="ob-box-strong ob-anim-pulse"/>
    <rect x="169" y="61" width="18" height="14" rx="3" class="ob-accent-fill"/>
    <path d="M173 61v-5a5 5 0 0 1 10 0v5" class="ob-accent-stroke" fill="none" stroke-width="2.2"/>
    <g class="ob-anim-float">
      <rect x="244" y="30" width="92" height="68" rx="12" class="ob-box-strong"/>
      <path d="M276 64l10 10 20-20" class="ob-accent-stroke" fill="none" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/>
    </g>
  </svg>`;
}

export function onboardingBannerHtml(m: Messages, visible: boolean, enabled: boolean): string {
  if (!visible) return "";
  const disabled = enabled ? "" : "disabled";
  return `<section class="panel onboarding-banner" id="onboarding-banner">
    <div class="onboarding-banner-body">
      <div><strong>${escape(m.obBannerTitle)}</strong><p class="small">${escape(m.obBannerText)}</p></div>
      <div class="actions">
        <button id="onboarding-open" class="primary" ${disabled}>${escape(m.obStart)}</button>
        <button id="onboarding-dismiss" class="quiet" ${disabled}>${escape(m.obDismiss)}</button>
      </div>
    </div>
  </section>`;
}

export function onboardingWizardHtml(
  step: number | null,
  hasKeys: boolean,
  m: Messages,
  enabled: boolean,
): string {
  if (step === null) return "";
  const disabled = enabled ? "" : "disabled";
  const clamped = Math.max(1, Math.min(4, step));
  const titles = [m.obStep1Title, m.obStep2Title, m.obStep3Title, m.obStep4Title];
  const descs = [m.obStep1Desc, m.obStep2Desc, m.obStep3Desc, m.obStep4Desc];
  const tips = [
    m.obStep1Tip,
    hasKeys ? `✓ ${m.obStep2HasKeys}` : m.obStep2NoKeys,
    m.obStep3Tip,
    m.obStep4Tip,
  ];

  return `<section class="panel onboarding-wizard" id="onboarding-wizard" role="region" aria-label="${escape(m.obOpenButton)}">
    <div class="panel-heading">
      <span class="eyebrow">${escape(m.obStepLabel)} ${clamped} / 4</span>
      <button id="onboarding-close" class="quiet" ${disabled}>${escape(m.obDismiss)}</button>
    </div>
    <div class="ob-progress" aria-hidden="true">${[1, 2, 3, 4].map(n => `<span class="ob-dot ${n <= clamped ? "active" : ""}"></span>`).join("")}</div>
    <div class="ob-stage" data-ob-step="${clamped}">
      ${stepAnimationSvg(clamped)}
      <h2>${escape(titles[clamped - 1])}</h2>
      <p>${escape(descs[clamped - 1])}</p>
      <p class="small ob-tip">${escape(tips[clamped - 1])}</p>
    </div>
    <div class="actions ob-actions">
      ${clamped > 1 ? `<button id="onboarding-prev" class="secondary" ${disabled}>← ${escape(m.obPrev)}</button>` : ""}
      ${clamped === 2 ? `<button id="onboarding-go-keys" class="secondary" ${disabled}>${escape(m.obStep2Action)} ↗</button>` : ""}
      ${clamped < 4 ? `<button id="onboarding-next" class="primary" ${disabled}>${escape(m.obNext)} →</button>` : `
        <button id="onboarding-finish-simple" class="primary" ${disabled}>${escape(m.obFinishSimple)}</button>
        <button id="onboarding-finish-advanced" class="secondary" ${disabled}>${escape(m.obFinishAdvanced)}</button>
      `}
    </div>
  </section>`;
}
