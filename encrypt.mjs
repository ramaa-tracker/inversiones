// Cifra data.json con la clave pública (RSA-OAEP + AES-GCM) y escribe data.enc.json.
// Uso: node encrypt.mjs [ruta/a/data.json]
import { readFileSync, writeFileSync } from 'node:fs';
const { subtle } = globalThis.crypto;
const src = process.argv[2] || 'data.json';
const b64 = b => Buffer.from(b).toString('base64');
const pem = readFileSync(new URL('./public-key.pem', import.meta.url), 'utf8');
const spki = Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ''), 'base64');
const pub = await subtle.importKey('spki', spki, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['wrapKey']);
const aes = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
const iv = crypto.getRandomValues(new Uint8Array(12));
const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, aes, readFileSync(src));
const key = await subtle.wrapKey('raw', aes, pub, { name: 'RSA-OAEP' });
writeFileSync('data.enc.json', JSON.stringify({ v: 1, key: b64(key), iv: b64(iv), ct: b64(ct) }));
console.log('data.enc.json listo');
