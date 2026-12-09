(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory(globalThis.crypto || require("crypto").webcrypto);
  } else {
    root.WichtelCore = factory(root.crypto);
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function (cryptoApi) {
  "use strict";

  const PARTICIPANTS = [
    "Tobi",
    "Laurenz",
    "Jan",
    "Jörn",
    "Jana",
    "Jordi",
    "Joline",
    "Emil",
    "Mathis"
  ];

  const PIN_ALPHABET = "0123456789";
  const PAD_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
  const CODE_LENGTH = 4;
  const PBKDF2_ITERATIONS = 250000;
  const PAYLOAD_BYTES = 96;

  // Mutual exclusions: neither side may draw the other
  const EXCLUDED_PAIRS = [["Emil", "Joline"]];

  function normalizeKey(name) {
    return String(name || "")
      .normalize("NFC")
      .trim()
      .toLocaleLowerCase("de-DE");
  }

  function normalizeCode(code) {
    return String(code || "")
      .normalize("NFC")
      .toUpperCase()
      .replace(/[\s-]+/g, "");
  }

  const PARTICIPANT_MAP = new Map(
    PARTICIPANTS.map((name) => [normalizeKey(name), name])
  );

  const EXCLUSION_MAP = new Map();
  for (const [a, b] of EXCLUDED_PAIRS) {
    const keyA = normalizeKey(a);
    const keyB = normalizeKey(b);
    if (!EXCLUSION_MAP.has(keyA)) EXCLUSION_MAP.set(keyA, new Set());
    if (!EXCLUSION_MAP.has(keyB)) EXCLUSION_MAP.set(keyB, new Set());
    EXCLUSION_MAP.get(keyA).add(keyB);
    EXCLUSION_MAP.get(keyB).add(keyA);
  }

  function resolveParticipant(inputName) {
    return PARTICIPANT_MAP.get(normalizeKey(inputName)) || null;
  }

  function isForbiddenPair(giver, receiver) {
    const gKey = normalizeKey(giver);
    const rKey = normalizeKey(receiver);
    if (gKey === rKey) return true;
    const blocked = EXCLUSION_MAP.get(gKey);
    return Boolean(blocked && blocked.has(rKey));
  }

  function randomInt(maxExclusive) {
    if (!cryptoApi || typeof cryptoApi.getRandomValues !== "function") {
      throw new Error("Kryptografischer Zufallsgenerator nicht verfügbar.");
    }
    const maxValid = Math.floor(0x100000000 / maxExclusive) * maxExclusive;
    const buf = new Uint32Array(1);
    while (true) {
      cryptoApi.getRandomValues(buf);
      if (buf[0] < maxValid) {
        return buf[0] % maxExclusive;
      }
    }
  }

  function randomFromAlphabet(length, alphabet) {
    let out = "";
    for (let i = 0; i < length; i++) {
      out += alphabet[randomInt(alphabet.length)];
    }
    return out;
  }

  function generateAccessCode() {
    return randomFromAlphabet(CODE_LENGTH, PIN_ALPHABET);
  }

  function formatAccessCode(code) {
    return normalizeCode(code);
  }

  function createValidDraw() {
    const n = PARTICIPANTS.length;
    for (let attempt = 0; attempt < 5000; attempt++) {
      const receivers = [...PARTICIPANTS];
      for (let i = n - 1; i > 0; i--) {
        const j = randomInt(i + 1);
        [receivers[i], receivers[j]] = [receivers[j], receivers[i]];
      }

      let valid = true;
      for (let i = 0; i < n; i++) {
        if (isForbiddenPair(PARTICIPANTS[i], receivers[i])) {
          valid = false;
          break;
        }
      }

      if (valid) {
        return PARTICIPANTS.map((giver, idx) => ({
          giver,
          receiver: receivers[idx]
        }));
      }
    }
    throw new Error("Keine gültige Auslosung gefunden.");
  }

  function toBase64(uint8) {
    let binary = "";
    for (let i = 0; i < uint8.length; i++) {
      binary += String.fromCharCode(uint8[i]);
    }
    if (typeof btoa === "function") {
      return btoa(binary);
    }
    return Buffer.from(uint8).toString("base64");
  }

  function fromBase64(b64) {
    if (typeof atob === "function") {
      const binary = atob(b64);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
      }
      return bytes;
    }
    return new Uint8Array(Buffer.from(b64, "base64"));
  }

  function assertSubtleCrypto() {
    if (!cryptoApi || !cryptoApi.subtle) {
      throw new Error(
        "WebCrypto ist in diesem Browser-Kontext nicht verfügbar. Bitte öffne die Seite über HTTPS (GitHub Pages) oder einen lokalen Webserver."
      );
    }
  }

  async function deriveAesKey(canonicalName, normalizedCode, saltBytes) {
    assertSubtleCrypto();
    const enc = new TextEncoder();
    const secretMaterial = enc.encode(normalizeKey(canonicalName) + ":" + normalizedCode);
    const baseKey = await cryptoApi.subtle.importKey(
      "raw",
      secretMaterial,
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return cryptoApi.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: saltBytes,
        iterations: PBKDF2_ITERATIONS,
        hash: "SHA-256"
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  function buildPaddedPayload(receiver) {
    const enc = new TextEncoder();
    const baseBytes = enc.encode(JSON.stringify({ r: receiver, p: "" })).length;
    const padLen = Math.max(0, PAYLOAD_BYTES - baseBytes);
    const padding = randomFromAlphabet(padLen, PAD_ALPHABET);
    const encoded = enc.encode(JSON.stringify({ r: receiver, p: padding }));
    if (encoded.length !== PAYLOAD_BYTES) {
      throw new Error("Unerwartete Payload-Länge.");
    }
    return encoded;
  }

  async function encryptEntry(giver, receiver, code) {
    const canonicalGiver = resolveParticipant(giver);
    const canonicalReceiver = resolveParticipant(receiver);
    if (!canonicalGiver || !canonicalReceiver) {
      throw new Error("Ungültiger Teilnehmer.");
    }

    const salt = new Uint8Array(16);
    const iv = new Uint8Array(12);
    cryptoApi.getRandomValues(salt);
    cryptoApi.getRandomValues(iv);

    const normalizedCode = normalizeCode(code);
    const key = await deriveAesKey(canonicalGiver, normalizedCode, salt);
    const aad = new TextEncoder().encode("wichteln-2026:" + normalizeKey(canonicalGiver));
    const plaintext = buildPaddedPayload(canonicalReceiver);

    const encrypted = await cryptoApi.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      key,
      plaintext
    );

    return {
      salt: toBase64(salt),
      iv: toBase64(iv),
      data: toBase64(new Uint8Array(encrypted))
    };
  }

  async function decryptEntry(giver, code, entry) {
    const canonicalGiver = resolveParticipant(giver);
    if (!canonicalGiver || !entry || !entry.salt || !entry.iv || !entry.data) {
      throw new Error("Ungültiger Eintrag.");
    }

    const normalizedCode = normalizeCode(code);
    if (normalizedCode.length < CODE_LENGTH) {
      throw new Error("Code unvollständig.");
    }

    const salt = fromBase64(entry.salt);
    const iv = fromBase64(entry.iv);
    const ciphertext = fromBase64(entry.data);

    const key = await deriveAesKey(canonicalGiver, normalizedCode, salt);
    const aad = new TextEncoder().encode("wichteln-2026:" + normalizeKey(canonicalGiver));

    const decrypted = await cryptoApi.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      key,
      ciphertext
    );

    const parsed = JSON.parse(new TextDecoder().decode(decrypted));
    const partner = resolveParticipant(parsed.r);
    if (!partner) {
      throw new Error("Ungültiger Inhalt.");
    }
    return partner;
  }

  async function generateRoundBundle() {
    const pairs = createValidDraw();
    const roundId = "2026-" + randomFromAlphabet(4, PAD_ALPHABET);
    const entries = {};
    const credentials = [];

    for (const { giver, receiver } of pairs) {
      const code = generateAccessCode();
      entries[normalizeKey(giver)] = await encryptEntry(giver, receiver, code);
      credentials.push({
        name: giver,
        code,
        formattedCode: formatAccessCode(code)
      });
    }

    // Shuffle credential display order so list order carries zero pattern
    for (let i = credentials.length - 1; i > 0; i--) {
      const j = randomInt(i + 1);
      [credentials[i], credentials[j]] = [credentials[j], credentials[i]];
    }

    const bundle = {
      version: 1,
      roundId,
      createdAt: new Date().toISOString(),
      entries
    };

    const drawDataScript =
      "// Automatisch generierte Wichtel-Auslosung (verschluesselt)\n" +
      "window.WICHTEL_DATA = " +
      JSON.stringify(bundle, null, 2) +
      ";\n";

    return {
      bundle,
      credentials,
      drawDataScript
    };
  }

  return {
    PARTICIPANTS,
    EXCLUDED_PAIRS,
    CODE_LENGTH,
    normalizeKey,
    normalizeCode,
    resolveParticipant,
    isForbiddenPair,
    formatAccessCode,
    createValidDraw,
    encryptEntry,
    decryptEntry,
    generateRoundBundle
  };
});
