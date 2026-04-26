#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { readdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const MANIFEST_PATH = path.join(ROOT_DIR, 'open-source-export.manifest.json');
const TEXT_EXTENSIONS = new Set([
  '.c', '.cc', '.conf', '.cpp', '.css', '.csv', '.env', '.h', '.hpp', '.html', '.js', '.json', '.jsx', '.lock', '.md', '.mjs', '.rs', '.sh', '.sql', '.toml', '.ts', '.tsx', '.txt', '.yml', '.yaml', '',
]);

const PLACEHOLDER_VALUES = new Set([
  '00000000000000000000000000000000',
  '00000000-0000-0000-0000-000000000000',
  '1001',
  '1002',
  '1003',
  '1004',
  '1005',
  '1006',
  '1007',
]);

const globCache = new Map();

const args = parseArgs(process.argv.slice(2));
const manifest = JSON.parse(readFileSync(MANIFEST_PATH, 'utf8'));
const outputDir = path.resolve(ROOT_DIR, args.output || manifest.defaultOutputDir);
const generate = args.generate === true;

const failures = [];
const warnings = [];

const candidates = await listCandidateFiles();
const selected = selectPublicFiles(candidates, manifest);
const entries = await buildExportEntries(selected, manifest);

validateRequiredFiles(entries, manifest.requiredFiles || []);
validateEntryPaths(entries, manifest.privatePathDeny || []);
await validateEntryContents(entries);

if (failures.length > 0) {
  console.error('Open-source export validation failed:');
  for (const failure of failures) {
    console.error(`- ${failure}`);
  }
  process.exit(1);
}

if (generate) {
  await writeExport(entries, outputDir);
}

for (const warning of warnings) {
  console.warn(`warning: ${warning}`);
}

const action = generate ? `Generated ${entries.length} files at ${path.relative(ROOT_DIR, outputDir)}` : `Validated ${entries.length} public export files`;
console.log(action);

function parseArgs(argv) {
  const parsed = {};
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (!arg.startsWith('--')) {
      throw new Error(`Unexpected positional argument '${arg}'`);
    }
    const key = arg.slice(2);
    const next = argv[index + 1];
    if (!next || next.startsWith('--')) {
      parsed[key] = true;
    } else {
      parsed[key] = next;
      index += 1;
    }
  }
  return parsed;
}

async function listCandidateFiles() {
  if (existsSync(path.join(ROOT_DIR, '.git'))) {
    try {
      const raw = execFileSync('git', ['ls-files', '-co', '--exclude-standard', '-z'], {
        cwd: ROOT_DIR,
        encoding: 'utf8',
      });
      return raw
        .split('\0')
        .filter(Boolean)
        .filter((filePath) => existsSync(path.join(ROOT_DIR, filePath)) && statSync(path.join(ROOT_DIR, filePath)).isFile())
        .sort((a, b) => a.localeCompare(b));
    } catch (error) {
      warnings.push(`git ls-files failed, falling back to filesystem walk: ${error.message}`);
    }
  }

  return walkFiles(ROOT_DIR);
}

async function walkFiles(dir) {
  const files = [];
  const names = await readdir(dir, { withFileTypes: true });
  for (const name of names) {
    const absolute = path.join(dir, name.name);
    const relative = toPosix(path.relative(ROOT_DIR, absolute));
    if (name.isDirectory()) {
      if (matchesAny(relative, manifest.privatePathDeny || [])) {
        continue;
      }
      await walkFiles(absolute).then((children) => files.push(...children));
    } else if (name.isFile()) {
      files.push(relative);
    }
  }
  return files.sort((a, b) => a.localeCompare(b));
}

function selectPublicFiles(files, policy) {
  return files.filter((filePath) => {
    if (!matchesAny(filePath, policy.include || [])) {
      return false;
    }
    return !matchesAny(filePath, policy.privatePathDeny || []);
  });
}

async function buildExportEntries(files, policy) {
  const entries = [];
  for (const filePath of files) {
    const sourcePath = path.join(ROOT_DIR, filePath);
    const buffer = await readFile(sourcePath);
    let content = buffer;
    if (filePath === 'package.json') {
      content = Buffer.from(sanitizePackageJson(buffer.toString('utf8'), policy), 'utf8');
    }
    if (filePath === '.gitignore') {
      content = Buffer.from(sanitizeGitignore(buffer.toString('utf8')), 'utf8');
    }
    entries.push({ sourcePath, destinationPath: filePath, content });
  }
  return entries.sort((a, b) => a.destinationPath.localeCompare(b.destinationPath));
}

function sanitizeGitignore(raw) {
  return raw
    .split(/\r?\n/u)
    .filter((line) => !new Set([
      ['!', 'cloudflare-workers', 'wrangler.production.toml'].join('/'),
      ['!docs', 'enterprise-launch', `${['production', 'secret', 'manifest'].join('-')}.json`].join('/'),
    ]).has(line.trim()))
    .join('\n');
}

function sanitizePackageJson(raw, policy) {
  const packageJson = JSON.parse(raw);
  const scripts = packageJson.scripts || {};
  const privatePrefixes = policy.privateScriptPrefixes || [];
  const privateNames = new Set(policy.privateScriptNames || []);
  const publicRepository = policy.publicRepository || {};
  const publicRepositoryUrl = publicRepository.url || 'https://github.com/kevinseabourne/decentralised-db';

  for (const scriptName of Object.keys(scripts)) {
    if (privateNames.has(scriptName) || privatePrefixes.some((prefix) => scriptName.startsWith(prefix))) {
      delete scripts[scriptName];
    }
  }

  scripts['ci:open-source-export'] = 'node scripts/ci/validate-open-source-export.mjs';
  scripts['ops:open-source:export'] = 'node scripts/ci/validate-open-source-export.mjs --generate';
  packageJson.scripts = scripts;

  packageJson.repository = {
    type: 'git',
    url: `${publicRepositoryUrl}.git`,
  };
  packageJson.homepage = `${publicRepositoryUrl}#readme`;
  packageJson.bugs = {
    url: `${publicRepositoryUrl}/issues`,
  };

  return `${JSON.stringify(packageJson, null, '\t')}\n`;
}

function validateRequiredFiles(entries, requiredFiles) {
  const paths = new Set(entries.map((entry) => entry.destinationPath));
  for (const filePath of requiredFiles) {
    if (!paths.has(filePath)) {
      failures.push(`Required public file is missing from export: ${filePath}`);
    }
  }
}

function validateEntryPaths(entries, deniedPatterns) {
  for (const entry of entries) {
    if (matchesAny(entry.destinationPath, deniedPatterns)) {
      failures.push(`Private path selected for public export: ${entry.destinationPath}`);
    }
  }
}

async function validateEntryContents(entries) {
  const privateValues = collectPrivateWranglerValues();
  for (const entry of entries) {
    if (!isProbablyText(entry.destinationPath, entry.content)) {
      continue;
    }
    const text = entry.content.toString('utf8');
    for (const issue of scanText(entry.destinationPath, text, privateValues)) {
      failures.push(issue);
    }
  }
}

function collectPrivateWranglerValues() {
  const productionWrangler = path.join(ROOT_DIR, 'cloudflare-workers', 'wrangler.production.toml');
  if (!existsSync(productionWrangler)) {
    return [];
  }

  const text = readFileSync(productionWrangler, 'utf8');
  const sensitiveKeys = new Set(['account_id', 'id', 'database_id', 'database_name', 'bucket_name']);
  const values = new Set();

  for (const line of text.split(/\r?\n/u)) {
    const match = line.match(/^\s*([A-Za-z0-9_]+)\s*=\s*"([^"]+)"\s*$/u);
    if (!match) {
      continue;
    }
    const [, key, value] = match;
    if (sensitiveKeys.has(key) && !PLACEHOLDER_VALUES.has(value)) {
      values.add(value);
    }
  }

  return Array.from(values).filter((value) => value.length >= 8);
}

function scanText(filePath, text, privateValues) {
  const issues = [];
  const checks = [
    [/glpat-[A-Za-z0-9_-]{20,}/u, 'GitLab personal access token literal'],
    [/ghp_[A-Za-z0-9_]{20,}/u, 'GitHub personal access token literal'],
    [/sk-[A-Za-z0-9_-]{24,}/u, 'OpenAI-style API key literal'],
    [/\b(?:CF_API_TOKEN|CLOUDFLARE_API_TOKEN|GITLAB_TOKEN|INTERNAL_SERVICE_AUTH_TOKEN)\s*=\s*[^\s#]+/u, 'inline sensitive token assignment'],
    [/\b[A-Z0-9_]*(?:SECRET|TOKEN|API_KEY)[A-Z0-9_]*\s*=\s*"(?!REPLACE_ME|TODO|example|placeholder)[^"]{12,}"/u, 'high-confidence inline secret assignment'],
  ];

  for (const [regex, label] of checks) {
    if (regex.test(text)) {
      issues.push(`${filePath}: ${label}`);
    }
  }

  if (!new Set(['open-source-export.manifest.json', 'scripts/ci/validate-open-source-export.mjs']).has(filePath)) {
    const privateBreadcrumbChecks = [
      [new RegExp(['local', 'launch-evidence'].join('/'), 'u'), 'private launch evidence path reference'],
      [new RegExp(['artifacts', 'enterprise-go-live'].join('/'), 'u'), 'private go-live artifact path reference'],
      [new RegExp(['internal', 'service', 'auth', 'token'].join('-'), 'u'), 'private token file reference'],
      [new RegExp(['r2', 'media', 'backfill', 'manifest'].join('-'), 'u'), 'private media backfill manifest reference'],
      [new RegExp(['production', 'secret', 'manifest'].join('-') + '\\.json', 'u'), 'private production secret manifest reference'],
      [new RegExp(['PROD_SECRET', 'ROTATION_EVIDENCE'].join('_'), 'u'), 'private live evidence variable reference'],
      [new RegExp(['SENSITIVE_RESIDUE', 'AUDIT_EVIDENCE'].join('_'), 'u'), 'private live evidence variable reference'],
      [new RegExp(['D1_MIGRATION', 'DRILL_EVIDENCE'].join('_'), 'u'), 'private live evidence variable reference'],
      [new RegExp(['scripts', 'ops', 'audit-r2-residue.mjs'].join('/').replace('.', '\\.'), 'u'), 'private ops script reference'],
      [new RegExp(['scripts', 'ops', 'backfill-r2-media-encryption.mjs'].join('/').replace('.', '\\.'), 'u'), 'private ops script reference'],
    ];
    for (const [regex, label] of privateBreadcrumbChecks) {
      if (regex.test(text)) {
        issues.push(`${filePath}: ${label}`);
      }
    }
  }

  if (/wrangler(\.toml|\.production\.toml|\.toml\.example)$/u.test(filePath)) {
    const assignmentChecks = [
      [/^\s*account_id\s*=\s*"(?!0{32}")[0-9a-f]{32}"\s*$/imu, 'real Cloudflare account_id'],
      [/^\s*(?:id|database_id)\s*=\s*"(?!0{32}|00000000-0000-0000-0000-000000000000)[0-9a-f-]{32,36}"\s*$/imu, 'real Cloudflare binding/database id'],
    ];
    for (const [regex, label] of assignmentChecks) {
      if (regex.test(text)) {
        issues.push(`${filePath}: ${label}`);
      }
    }
  }

  for (const value of privateValues) {
    if (text.includes(value)) {
      issues.push(`${filePath}: contains private production Wrangler value '${redact(value)}'`);
    }
  }

  return issues;
}

async function writeExport(entries, destinationRoot) {
  assertSafeOutputDir(destinationRoot);
  rmSync(destinationRoot, { recursive: true, force: true });
  mkdirSync(destinationRoot, { recursive: true });

  for (const entry of entries) {
    const destination = path.join(destinationRoot, entry.destinationPath);
    mkdirSync(path.dirname(destination), { recursive: true });
    await writeFile(destination, entry.content);
    if (isExecutable(entry.sourcePath)) {
      chmodSync(destination, statSync(entry.sourcePath).mode);
    }
  }

  const readmePath = path.join(destinationRoot, 'PUBLIC_EXPORT_README.md');
  writeFileSync(readmePath, 'This tree was generated by `pnpm run ops:open-source:export` from a private source repository. It intentionally excludes private Git history, production ops, secrets, local evidence, and live deployment configuration.\n');
}

function assertSafeOutputDir(destinationRoot) {
  const relative = toPosix(path.relative(ROOT_DIR, destinationRoot));
  if (relative.startsWith('..') || path.isAbsolute(relative)) {
    throw new Error(`Refusing to write export outside repository without a dedicated manual copy step: ${destinationRoot}`);
  }
  if (!relative.startsWith('artifacts/open-source-export/')) {
    throw new Error(`Refusing to remove non-export directory: ${relative}`);
  }
}

function isExecutable(filePath) {
  try {
    return (statSync(filePath).mode & 0o111) !== 0;
  } catch {
    return false;
  }
}

function isProbablyText(filePath, buffer) {
  const extension = path.extname(filePath).toLowerCase();
  if (!TEXT_EXTENSIONS.has(extension)) {
    return false;
  }
  return !buffer.subarray(0, 512).includes(0);
}

function matchesAny(filePath, patterns) {
  return patterns.some((pattern) => globToRegExp(pattern).test(filePath));
}

function globToRegExp(pattern) {
  if (globCache.has(pattern)) {
    return globCache.get(pattern);
  }

  const source = pattern
    .split('/')
    .map((part) => {
      if (part === '**') {
        return '(?:.*)';
      }
      return part
        .replace(/[.+^${}()|[\]\\]/gu, '\\$&')
        .replace(/\*/gu, '[^/]*')
        .replace(/\?/gu, '[^/]');
    })
    .join('/');
  const regex = new RegExp(`^${source}$`, 'u');
  globCache.set(pattern, regex);
  return regex;
}

function toPosix(filePath) {
  return filePath.split(path.sep).join('/');
}

function redact(value) {
  if (value.length <= 8) {
    return `${value.slice(0, 1)}…${value.slice(-1)}`;
  }
  return `${value.slice(0, 4)}…${value.slice(-4)}`;
}
