import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises';
import { dirname, relative, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { files } from './static-files.js';

const output = new URL('./dist/', import.meta.url);
const allowed = new Set(files.values());
await mkdir(output, {recursive:true});
// Fail on stale or unexpected files instead of deleting local work or publishing it.
for (const item of await readdir(output, {recursive:true, withFileTypes:true})) {
  if (item.isDirectory()) continue;
  const path = fileURLToPath(output);
  const name = relative(path, join(item.parentPath, item.name)).replaceAll('\\','/');
  if (!item.isFile() || !allowed.has(name)) throw Error('Unexpected publish entry: ' + name);
}
for (const file of allowed) {
  const data = await readFile(new URL(file, import.meta.url));
  if (/\.map$/i.test(file) || /source[M]appingURL\s*=/i.test(data.toString('latin1'))) {
    throw Error('Source map detected in ' + file);
  }
  const destination = fileURLToPath(new URL(file, output));
  await mkdir(dirname(destination), {recursive:true});
  await writeFile(destination, data);
}
console.log('Static files ready:', allowed.size, '· source maps: 0');
