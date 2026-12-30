import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const [mode, inputPath, outputTarget] = process.argv.slice(2);
const rawKey = (process.env.QN_VAULT_KEY || '').trim();
if (!/^[0-9a-fA-F]{64}$/.test(rawKey)) {
  console.error('Invalid 256-bit hex key in QN_VAULT_KEY');
  process.exit(2);
}
const key = Buffer.from(rawKey, 'hex');
const CHUNK_SIZE = 40 * 1024 * 1024;

if (mode === 'encrypt') {
  fs.mkdirSync(outputTarget, { recursive: true });
  for (const old of fs.readdirSync(outputTarget)) {
    if (old.endsWith('.enc')) fs.unlinkSync(path.join(outputTarget, old));
  }
  const fd = fs.openSync(inputPath, 'r');
  const stat = fs.fstatSync(fd);
  const buf = Buffer.allocUnsafe(CHUNK_SIZE);
  let offset = 0;
  let idx = 0;
  while (offset < stat.size) {
    const toRead = Math.min(CHUNK_SIZE, stat.size - offset);
    const bytesRead = fs.readSync(fd, buf, 0, toRead, offset);
    if (bytesRead <= 0) break;
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(Buffer.from(`qn-vault-chunk:${idx}`, 'utf8'));
    const enc1 = cipher.update(buf.subarray(0, bytesRead));
    const enc2 = cipher.final();
    const tag = cipher.getAuthTag();
    const outName = `chunk_${String(idx).padStart(4, '0')}.enc`;
    fs.writeFileSync(path.join(outputTarget, outName), Buffer.concat([iv, tag, enc1, enc2]));
    offset += bytesRead;
    idx += 1;
  }
  fs.closeSync(fd);
  console.log(`Encrypted ${stat.size} bytes into ${idx} chunks at ${outputTarget}`);
} else if (mode === 'decrypt') {
  const files = fs
    .readdirSync(inputPath)
    .filter((f) => /^chunk_\d{4}\.enc$/.test(f))
    .sort();
  if (files.length === 0) {
    console.error('No encrypted chunks found in ' + inputPath);
    process.exit(3);
  }
  fs.mkdirSync(path.dirname(outputTarget), { recursive: true });
  const outFd = fs.openSync(outputTarget, 'w');
  let totalPlain = 0;
  files.forEach((f, idx) => {
    const raw = fs.readFileSync(path.join(inputPath, f));
    const iv = raw.subarray(0, 12);
    const tag = raw.subarray(12, 28);
    const body = raw.subarray(28);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(Buffer.from(`qn-vault-chunk:${idx}`, 'utf8'));
    decipher.setAuthTag(tag);
    const dec1 = decipher.update(body);
    const dec2 = decipher.final();
    fs.writeSync(outFd, dec1);
    if (dec2.length > 0) fs.writeSync(outFd, dec2);
    totalPlain += dec1.length + dec2.length;
  });
  fs.closeSync(outFd);
  console.log(`Decrypted ${files.length} chunks (${totalPlain} bytes) -> ${outputTarget}`);
} else {
  console.error('Usage: node vault_crypto.mjs <encrypt|decrypt> <input> <output>');
  process.exit(1);
}
