
"use strict";

/*
 * ABOBI STEGOLAB
 * Version: 0.1.0
 * Initial carrier: PNG using RGB LSB
 *
 * Security:
 * - PBKDF2-HMAC-SHA-256
 * - 310,000 iterations
 * - AES-256-GCM
 */

const MAGIC = new Uint8Array([0x41, 0x42, 0x53, 0x54]); // ABST
const VERSION = 1;
const KDF_ID = 1;
const CIPHER_ID = 1;

const SALT_LENGTH = 16;
const NONCE_LENGTH = 12;
const HEADER_LENGTH = 39;
const TAG_LENGTH = 16;
const KDF_ITERATIONS = 310000;

const $ = (id) => document.getElementById(id);

let coverImage = null;

// ---------- USER INTERFACE ----------

function setStatus(id, message, isError = false) {
  const element = $(id);
  element.textContent = message;
  element.style.color = isError ? "#ff7777" : "#8ee6b2";
}

function checkPassword(password) {
  if (password.length < 12) {
    throw new Error("Use a password of at least 12 characters.");
  }
}

function readFile(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();

    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(new Error("Could not read the file."));

    reader.readAsDataURL(file);
  });
}

function loadImage(source) {
  return new Promise((resolve, reject) => {
    const image = new Image();

    image.onload = () => resolve(image);
    image.onerror = () => reject(new Error("Could not load the image."));

    image.src = source;
  });
}

// ---------- CRYPTOGRAPHY ----------

async function deriveKey(password, salt) {
  const encoder = new TextEncoder();

  const passwordKey = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: KDF_ITERATIONS,
      hash: "SHA-256"
    },
    passwordKey,
    {
      name: "AES-GCM",
      length: 256
    },
    false,
    ["encrypt", "decrypt"]
  );
}

function createHeader(salt, nonce, ciphertextLength) {
  const header = new Uint8Array(HEADER_LENGTH);
  const view = new DataView(header.buffer);

  header.set(MAGIC, 0);
  header[4] = VERSION;
  header[5] = KDF_ID;
  header[6] = CIPHER_ID;

  header.set(salt, 7);
  header.set(nonce, 23);

  view.setUint32(35, ciphertextLength, false);

  return header;
}

async function encryptMessage(message, password) {
  checkPassword(password);

  const encoder = new TextEncoder();
  const plaintext = encoder.encode(message);

  if (plaintext.length === 0) {
    throw new Error("Enter a message before encoding.");
  }

  const salt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LENGTH));

  const key = await deriveKey(password, salt);

  // AES-GCM appends a 16-byte authentication tag.
  const ciphertextLength = plaintext.length + TAG_LENGTH;

  const header = createHeader(salt, nonce, ciphertextLength);

  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData: header,
        tagLength: 128
      },
      key,
      plaintext
    )
  );

  const envelope = new Uint8Array(
    header.length + ciphertext.length
  );

  envelope.set(header, 0);
  envelope.set(ciphertext, header.length);

  return envelope;
}

async function decryptMessage(envelope, password) {
  checkPassword(password);

  if (envelope.length < HEADER_LENGTH + TAG_LENGTH) {
    throw new Error("Invalid or incomplete hidden data.");
  }

  const header = envelope.slice(0, HEADER_LENGTH);

  for (let i = 0; i < MAGIC.length; i++) {
    if (header[i] !== MAGIC[i]) {
      throw new Error("This is not an Abobi StegoLab payload.");
    }
  }

  if (header[4] !== VERSION) {
    throw new Error("Unsupported payload version.");
  }

  if (header[5] !== KDF_ID || header[6] !== CIPHER_ID) {
    throw new Error("Unsupported encryption settings.");
  }

  const view = new DataView(
    header.buffer,
    header.byteOffset,
    header.byteLength
  );

  const ciphertextLength = view.getUint32(35, false);

  if (
    ciphertextLength < TAG_LENGTH ||
    ciphertextLength !== envelope.length - HEADER_LENGTH
  ) {
    throw new Error("Payload length is invalid.");
  }

  const salt = header.slice(7, 23);
  const nonce = header.slice(23, 35);
  const ciphertext = envelope.slice(HEADER_LENGTH);

  const key = await deriveKey(password, salt);

  const plaintext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: nonce,
      additionalData: header,
      tagLength: 128
    },
    key,
    ciphertext
  );

  return new TextDecoder("utf-8", { fatal: true }).decode(plaintext);
}

// ---------- PNG IMAGE PROCESSING ----------

function imageToPixels(image) {
  const canvas = document.createElement("canvas");

  canvas.width = image.naturalWidth;
  canvas.height = image.naturalHeight;

  const context = canvas.getContext("2d", {
    willReadFrequently: true
  });

  context.drawImage(image, 0, 0);

  return {
    canvas,
    context,
    imageData: context.getImageData(
      0,
      0,
      canvas.width,
      canvas.height
    )
  };
}

function bytesToBits(bytes) {
  const bits = [];

  for (const byte of bytes) {
    for (let bit = 7; bit >= 0; bit--) {
      bits.push((byte >> bit) & 1);
    }
  }

  return bits;
}

function bitsToBytes(bits) {
  const bytes = new Uint8Array(bits.length / 8);

  for (let i = 0; i < bytes.length; i++) {
    let value = 0;

    for (let bit = 0; bit < 8; bit++) {
      value = (value << 1) | bits[i * 8 + bit];
    }

    bytes[i] = value;
  }

  return bytes;
}

function embedBytes(imageData, payload) {
  const data = imageData.data;

  // Four-byte big-endian payload length prefix.
  const lengthPrefix = new Uint8Array(4);
  new DataView(lengthPrefix.buffer).setUint32(
    0,
    payload.length,
    false
  );

  const fullPayload = new Uint8Array(
    lengthPrefix.length + payload.length
  );

  fullPayload.set(lengthPrefix, 0);
  fullPayload.set(payload, 4);

  const bits = bytesToBits(fullPayload);

  const availableChannels = Math.floor(data.length / 4) * 3;

  if (bits.length > availableChannels) {
    throw new Error(
      "Image capacity is too small for this message. Use a larger PNG or a shorter message."
    );
  }

  let bitIndex = 0;

  for (let pixel = 0; pixel < data.length / 4; pixel++) {
    for (let channel = 0; channel < 3; channel++) {
      if (bitIndex >= bits.length) break;

      const position = pixel * 4 + channel;

      data[position] =
        (data[position] & 0xFE) | bits[bitIndex];

      bitIndex++;
    }

    if (bitIndex >= bits.length) break;
  }

  return fullPayload.length;
}

function extractBytes(imageData) {
  const data = imageData.data;
  const bits = [];

  // Read the first four bytes: payload length.
  for (let pixel = 0; pixel < data.length / 4; pixel++) {
    for (let channel = 0; channel < 3; channel++) {
      const position = pixel * 4 + channel;
      bits.push(data[position] & 1);

      if (bits.length === 32) break;
    }

    if (bits.length === 32) break;
  }

  if (bits.length < 32) {
    throw new Error("Image is too small.");
  }

  const lengthBytes = bitsToBytes(bits);
  const payloadLength = new DataView(lengthBytes.buffer)
    .getUint32(0, false);

  const availableChannels = Math.floor(data.length / 4) * 3;
  const requiredBits = (payloadLength + 4) * 8;

  if (
    payloadLength < HEADER_LENGTH + TAG_LENGTH ||
    requiredBits > availableChannels
  ) {
    throw new Error("No valid StegoLab payload was found.");
  }

  const payloadBits = [];

  for (let pixel = 0; pixel < data.length / 4; pixel++) {
    for (let channel = 0; channel < 3; channel++) {
      const position = pixel * 4 + channel;

      payloadBits.push(data[position] & 1);

      if (payloadBits.length === requiredBits) break;
    }

    if (payloadBits.length === requiredBits) break;
  }

  const allBytes = bitsToBytes(payloadBits);

  return allBytes.slice(4);
}

// ---------- DOWNLOAD ----------

function downloadCanvas(canvas, filename) {
  canvas.toBlob((blob) => {
    if (!blob) {
      setStatus("encodeStatus", "Could not create PNG.", true);
      return;
    }

    const url = URL.createObjectURL(blob);
    const link = $("downloadLink");

    link.href = url;
    link.download = filename;
    link.textContent = "Download encoded PNG";
    link.hidden = false;
    link.click();
  }, "image/png");
}

// ---------- ENCODING ----------

$("coverFile").addEventListener("change", async (event) => {
  try {
    const file = event.target.files[0];

    if (!file) return;

    if (file.type !== "image/png") {
      throw new Error("Please select a PNG image.");
    }

    const source = await readFile(file);
    coverImage = await loadImage(source);

    $("coverName").textContent = file.name;
    $("coverPreview").src = source;
    $("coverPreview").hidden = false;

    setStatus("encodeStatus", "PNG image loaded successfully.");
  } catch (error) {
    setStatus("encodeStatus", error.message, true);
  }
});

$("encodeBtn").addEventListener("click", async () => {
  try {
    if (!coverImage) {
      throw new Error("Select a PNG image first.");
    }

    const message = $("message").value;
    const password = $("encodePassword").value;

    if (!message.trim()) {
      throw new Error("Enter the secret message.");
    }

    setStatus("encodeStatus", "Encrypting and embedding...");

    const envelope = await encryptMessage(message, password);
    const { canvas, imageData } = imageToPixels(coverImage);

    embedBytes(imageData, envelope);

    const context = canvas.getContext("2d");
    context.putImageData(imageData, 0, 0);

    downloadCanvas(canvas, "abobi-stegolab-encoded.png");

    setStatus("encodeStatus", "Message embedded successfully!");
  } catch (error) {
    setStatus("encodeStatus", error.message, true);
  }
});

// ---------- DECODING ----------

$("stegoFile").addEventListener("change", (event) => {
  const file = event.target.files[0];

  if (file) {
    $("stegoName").textContent = file.name;
  }
});

$("decodeBtn").addEventListener("click", async () => {
  try {
    const file = $("stegoFile").files[0];

    if (!file) {
      throw new Error("Select an encoded PNG image.");
    }

    if (file.type !== "image/png") {
      throw new Error("Please select a PNG image.");
    }

    const password = $("decodePassword").value;

    setStatus("decodeStatus", "Extracting and decrypting...");

    const source = await readFile(file);
    const image = await loadImage(source);

    const { imageData } = imageToPixels(image);
    const envelope = extractBytes(imageData);

    const message = await decryptMessage(envelope, password);

    $("recovered").value = message;

    setStatus("decodeStatus", "Message recovered successfully!");
  } catch (error) {
    $("recovered").value = "";

    const message =
      error.name === "OperationError"
        ? "Decryption failed. Check your password or image."
        : error.message;

    setStatus("decodeStatus", message, true);
  }
});
