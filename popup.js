const CHAR_SETS = {
  upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  lower: "abcdefghijklmnopqrstuvwxyz",
  digits: "0123456789",
  special: "!@#$%^&*()-_=+[]{};:,.?/"
};

const SIMILAR_CHARS = new Set(["l", "1", "I", "O", "0"]);

const DEFAULT_SETTINGS = {
  length: 16,
  useUpper: true,
  useLower: true,
  useDigits: true,
  useSpecial: true,
  excludeSimilar: false,
  requireEachType: true,
  customExclude: ""
};

const els = {
  passwordOutput: document.getElementById("passwordOutput"),
  regenerateBtn: document.getElementById("regenerateBtn"),
  copyBtn: document.getElementById("copyBtn"),
  copyStatus: document.getElementById("copyStatus"),
  lengthSlider: document.getElementById("lengthSlider"),
  lengthNumber: document.getElementById("lengthNumber"),
  useUpper: document.getElementById("useUpper"),
  useLower: document.getElementById("useLower"),
  useDigits: document.getElementById("useDigits"),
  useSpecial: document.getElementById("useSpecial"),
  excludeSimilar: document.getElementById("excludeSimilar"),
  requireEachType: document.getElementById("requireEachType"),
  customExclude: document.getElementById("customExclude"),
  strengthLabel: document.getElementById("strengthLabel"),
  strengthFill: document.getElementById("strengthFill"),
  warningMessage: document.getElementById("warningMessage")
};

let copyTimeoutId = null;

/**
 * Web Crypto API kullanarak [0, maxExclusive) aralığında yanlılık (modulo bias) olmadan tam sayı üretir.
 */
function secureRandomInt(maxExclusive) {
  if (!Number.isInteger(maxExclusive) || maxExclusive <= 0) {
    throw new Error("maxExclusive pozitif bir tam sayı olmalıdır.");
  }

  const maxUint32 = 0xffffffff;
  const limit = maxUint32 - (maxUint32 % maxExclusive);
  const buffer = new Uint32Array(1);

  let value = 0;
  do {
    crypto.getRandomValues(buffer);
    value = buffer[0];
  } while (value >= limit);

  return value % maxExclusive;
}

/**
 * Kriptografik olarak güvenli Fisher-Yates karıştırma algoritması.
 */
function secureShuffle(array) {
  const copy = [...array];
  for (let i = copy.length - 1; i > 0; i--) {
    const j = secureRandomInt(i + 1);
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
}

function getSettingsFromUI() {
  const rawLength = parseInt(els.lengthNumber.value, 10);
  const clampedLength = Number.isNaN(rawLength)
    ? DEFAULT_SETTINGS.length
    : Math.min(64, Math.max(8, rawLength));

  return {
    length: clampedLength,
    useUpper: els.useUpper.checked,
    useLower: els.useLower.checked,
    useDigits: els.useDigits.checked,
    useSpecial: els.useSpecial.checked,
    excludeSimilar: els.excludeSimilar.checked,
    requireEachType: els.requireEachType.checked,
    customExclude: els.customExclude.value
  };
}

function applySettingsToUI(settings) {
  const merged = { ...DEFAULT_SETTINGS, ...settings };
  const safeLen = Math.min(64, Math.max(8, Number(merged.length) || 16));

  els.lengthSlider.value = String(safeLen);
  els.lengthNumber.value = String(safeLen);
  els.useUpper.checked = Boolean(merged.useUpper);
  els.useLower.checked = Boolean(merged.useLower);
  els.useDigits.checked = Boolean(merged.useDigits);
  els.useSpecial.checked = Boolean(merged.useSpecial);
  els.excludeSimilar.checked = Boolean(merged.excludeSimilar);
  els.requireEachType.checked = Boolean(merged.requireEachType);
  els.customExclude.value = typeof merged.customExclude === "string" ? merged.customExclude : "";
}

function saveSettings(settings) {
  // Şifre kesinlikle saklanmaz; yalnızca tercihler kaydedilir.
  const payload = {
    length: settings.length,
    useUpper: settings.useUpper,
    useLower: settings.useLower,
    useDigits: settings.useDigits,
    useSpecial: settings.useSpecial,
    excludeSimilar: settings.excludeSimilar,
    requireEachType: settings.requireEachType,
    customExclude: settings.customExclude
  };

  if (chrome?.storage?.local) {
    chrome.storage.local.set(payload);
  }
}

function buildFilteredPools(settings) {
  const excluded = new Set([...settings.customExclude]);
  if (settings.excludeSimilar) {
    for (const ch of SIMILAR_CHARS) {
      excluded.add(ch);
    }
  }

  const activeFlags = [
    { enabled: settings.useUpper, chars: CHAR_SETS.upper },
    { enabled: settings.useLower, chars: CHAR_SETS.lower },
    { enabled: settings.useDigits, chars: CHAR_SETS.digits },
    { enabled: settings.useSpecial, chars: CHAR_SETS.special }
  ];

  const pools = [];
  for (const item of activeFlags) {
    if (!item.enabled) continue;
    const filtered = [...item.chars].filter((ch) => !excluded.has(ch));
    pools.push(filtered);
  }

  return pools;
}

function generatePassword(settings) {
  const pools = buildFilteredPools(settings);
  const nonEmptyPools = pools.filter((pool) => pool.length > 0);

  if (nonEmptyPools.length === 0) {
    return {
      password: "",
      error: "Kullanılabilir karakter kalmadı. En az bir tür seçin veya hariç tutulanları azaltın."
    };
  }

  if (settings.requireEachType) {
    if (pools.some((pool) => pool.length === 0)) {
      return {
        password: "",
        error: "Seçili karakter türlerinden bazılarında hiç karakter kalmadı."
      };
    }
    if (settings.length < pools.length) {
      return {
        password: "",
        error: `Her türden en az 1 karakter için uzunluk en az ${pools.length} olmalıdır.`
      };
    }
  }

  const combinedPool = [...new Set(nonEmptyPools.flat())];
  const resultChars = [];

  if (settings.requireEachType) {
    for (const pool of pools) {
      const idx = secureRandomInt(pool.length);
      resultChars.push(pool[idx]);
    }
  }

  while (resultChars.length < settings.length) {
    const idx = secureRandomInt(combinedPool.length);
    resultChars.push(combinedPool[idx]);
  }

  const shuffled = secureShuffle(resultChars);
  return { password: shuffled.join(""), error: "" };
}

function evaluateStrength(password, settings) {
  if (!password) {
    return { label: "Yok", percent: 0, color: "var(--muted)" };
  }

  let poolSize = 0;
  if (/[a-z]/.test(password)) poolSize += 26;
  if (/[A-Z]/.test(password)) poolSize += 26;
  if (/[0-9]/.test(password)) poolSize += 10;
  if (/[^a-zA-Z0-9]/.test(password)) poolSize += 24;

  if (settings.excludeSimilar) {
    poolSize = Math.max(10, poolSize - 5);
  }

  // Yaklaşık entropi (bit)
  const entropy = password.length * Math.log2(Math.max(poolSize, 2));

  if (entropy < 45 || password.length < 10) {
    return { label: "Zayıf", percent: 25, color: "var(--weak)" };
  }
  if (entropy < 70) {
    return { label: "Orta", percent: 52, color: "var(--medium)" };
  }
  if (entropy < 95) {
    return { label: "Güçlü", percent: 78, color: "var(--strong)" };
  }
  return { label: "Çok Güçlü", percent: 100, color: "var(--very-strong)" };
}

function updateStrengthUI(password, settings) {
  const info = evaluateStrength(password, settings);
  els.strengthLabel.textContent = info.label;
  els.strengthFill.style.width = `${info.percent}%`;
  els.strengthFill.style.backgroundColor = info.color;
}

function refreshGenerator({ persist = true } = {}) {
  const settings = getSettingsFromUI();
  els.lengthSlider.value = String(settings.length);
  els.lengthNumber.value = String(settings.length);

  if (persist) {
    saveSettings(settings);
  }

  const { password, error } = generatePassword(settings);
  els.warningMessage.textContent = error;

  if (error) {
    els.passwordOutput.value = "";
    els.copyBtn.disabled = true;
    updateStrengthUI("", settings);
    return;
  }

  els.passwordOutput.value = password;
  els.copyBtn.disabled = false;
  updateStrengthUI(password, settings);
}

async function copyPassword() {
  const value = els.passwordOutput.value;
  if (!value) return;

  try {
    await navigator.clipboard.writeText(value);
    showCopyFeedback("Kopyalandı!");
  } catch {
    els.passwordOutput.select();
    const ok = document.execCommand("copy");
    showCopyFeedback(ok ? "Kopyalandı!" : "Kopyalanamadı");
  }
}

function showCopyFeedback(message) {
  els.copyStatus.textContent = message;
  if (copyTimeoutId) {
    clearTimeout(copyTimeoutId);
  }
  copyTimeoutId = setTimeout(() => {
    els.copyStatus.textContent = "";
  }, 1500);
}

function bindEvents() {
  els.lengthSlider.addEventListener("input", () => {
    els.lengthNumber.value = els.lengthSlider.value;
    refreshGenerator({ persist: true });
  });

  els.lengthNumber.addEventListener("input", () => {
    const val = parseInt(els.lengthNumber.value, 10);
    if (!Number.isNaN(val)) {
      const clamped = Math.min(64, Math.max(8, val));
      els.lengthSlider.value = String(clamped);
    }
    refreshGenerator({ persist: true });
  });

  els.lengthNumber.addEventListener("blur", () => {
    refreshGenerator({ persist: true });
  });

  const settingInputs = [
    els.useUpper,
    els.useLower,
    els.useDigits,
    els.useSpecial,
    els.excludeSimilar,
    els.requireEachType,
    els.customExclude
  ];

  for (const input of settingInputs) {
    input.addEventListener("input", () => refreshGenerator({ persist: true }));
    input.addEventListener("change", () => refreshGenerator({ persist: true }));
  }

  els.regenerateBtn.addEventListener("click", () => {
    refreshGenerator({ persist: false });
  });

  els.copyBtn.addEventListener("click", copyPassword);
}

document.addEventListener("DOMContentLoaded", () => {
  bindEvents();

  if (chrome?.storage?.local) {
    chrome.storage.local.get(DEFAULT_SETTINGS, (stored) => {
      applySettingsToUI(stored);
      refreshGenerator({ persist: false });
    });
  } else {
    applySettingsToUI(DEFAULT_SETTINGS);
    refreshGenerator({ persist: false });
  }
});
