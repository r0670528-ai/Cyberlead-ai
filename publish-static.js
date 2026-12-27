import { lstat, mkdir, readFile, readdir, unlink, writeFile } from 'node:fs/promises';
import { dirname, relative, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { files } from './static-files.js';

const output = new URL('./dist/', import.meta.url);
const allowed = new Set(files.values());
await mkdir(output, {recursive:true});
if (!(await lstat(new URL('./dist', import.meta.url))).isDirectory()) throw Error('Expected a real dist directory');
// Fail on stale or unexpected files instead of deleting local work or publishing it.
for (const item of await readdir(output, {recursive:true, withFileTypes:true})) {
  if (item.isDirectory()) continue;
  const path = fileURLToPath(output);
  const name = relative(path, join(item.parentPath, item.name)).replaceAll('\\','/');
  // Netlify can prepopulate dist with a config copy before build.command.
  // The actual project config stays at the repository root, outside the site.
  if (name === 'netlify.toml' && item.isFile() && process.env.NETLIFY === 'true' && process.env.CI === 'true') {
    await unlink(new URL('netlify.toml', output));
    continue;
  }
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
