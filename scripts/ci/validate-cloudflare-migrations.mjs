#!/usr/bin/env node
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';

const repoRoot = process.cwd();
const migrationsDir = path.join(repoRoot, 'cloudflare-workers', 'migrations');
const requiredColumns = new Map([
  ['documents', ['id', 'owner_user_id', 'title', 'content', 'type', 'metadata', 'created_at', 'updated_at']],
  ['vector_metadata', ['doc_id', 'title', 'content_preview', 'type', 'user_id', 'category', 'tags', 'created_at', 'updated_at']],
  ['sdk_users', ['user_id', 'public_key', 'auth_public_key', 'device_id', 'created_at', 'last_seen']],
  ['sdk_auth_challenges', ['challenge_id', 'action', 'user_id', 'public_key', 'auth_public_key', 'device_id', 'challenge', 'created_at', 'expires_at', 'consumed_at']],
  ['sdk_sessions', ['session_id', 'user_id', 'device_id', 'created_at', 'expires_at', 'revoked_at', 'revoke_reason']],
]);

const fatal = [];
const schemas = new Map();
const migrationFiles = (await readdir(migrationsDir))
  .filter((name) => /^\d{3}_.+\.sql$/.test(name))
  .sort((a, b) => a.localeCompare(b));

if (migrationFiles.length === 0) {
  fatal.push('No Cloudflare D1 migrations found in cloudflare-workers/migrations.');
}

const seenPrefixes = new Set();
for (const file of migrationFiles) {
  const prefix = file.slice(0, 3);
  if (seenPrefixes.has(prefix)) {
    fatal.push(`Duplicate migration prefix ${prefix} in ${file}.`);
  }
  seenPrefixes.add(prefix);
}

for (const file of migrationFiles) {
  const sql = stripComments(await readFile(path.join(migrationsDir, file), 'utf8'));
  for (const statement of splitSqlStatements(sql)) {
    collectCreateTable(statement, file);
    collectAlterAddColumn(statement, file);
    collectRenameTable(statement);
  }
}

for (const [table, columns] of requiredColumns) {
  const knownColumns = schemas.get(table);
  if (!knownColumns) {
    fatal.push(`Required table ${table} is missing from Cloudflare migrations.`);
    continue;
  }

  for (const column of columns) {
    if (!knownColumns.has(column)) {
      fatal.push(`Required column ${table}.${column} is missing from Cloudflare migrations.`);
    }
  }
}

if (fatal.length > 0) {
  console.error('Cloudflare migration validation failed:');
  for (const error of fatal) {
    console.error(`- ${error}`);
  }
  process.exit(1);
}

console.log(`Validated ${migrationFiles.length} Cloudflare D1 migrations.`);

function stripComments(sql) {
  return sql
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .split('\n')
    .map((line) => line.replace(/--.*$/u, ''))
    .join('\n');
}

function splitSqlStatements(sql) {
  const statements = [];
  let current = '';
  let quote = null;

  for (let index = 0; index < sql.length; index += 1) {
    const char = sql[index];
    const next = sql[index + 1];
    current += char;

    if (quote) {
      if (char === quote && next === quote) {
        current += next;
        index += 1;
        continue;
      }
      if (char === quote) {
        quote = null;
      }
      continue;
    }

    if (char === '\'' || char === '"') {
      quote = char;
      continue;
    }

    if (char === ';') {
      const statement = current.slice(0, -1).trim();
      if (statement) {
        statements.push(statement);
      }
      current = '';
    }
  }

  const tail = current.trim();
  if (tail) {
    statements.push(tail);
  }
  return statements;
}

function collectCreateTable(statement, file) {
  const match = statement.match(/^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([`"\[]?\w+[`"\]]?)\s*\(/iu);
  if (!match) {
    return;
  }

  const table = normalizeIdentifier(match[1]);
  const openIndex = statement.indexOf('(');
  const closeIndex = findMatchingParen(statement, openIndex);
  if (closeIndex === -1) {
    fatal.push(`${file}: unable to parse CREATE TABLE ${table}.`);
    return;
  }

  const body = statement.slice(openIndex + 1, closeIndex);
  const columns = schemas.get(table) ?? new Set();
  for (const definition of splitTopLevelComma(body)) {
    const token = definition.trim().split(/\s+/u)[0];
    if (!token) {
      continue;
    }

    const normalized = normalizeIdentifier(token);
    if (isTableConstraint(normalized)) {
      continue;
    }

    columns.add(normalized);
  }
  schemas.set(table, columns);
}

function collectAlterAddColumn(statement, file) {
  const match = statement.match(/^ALTER\s+TABLE\s+([`"\[]?\w+[`"\]]?)\s+ADD\s+COLUMN\s+([`"\[]?\w+[`"\]]?)/iu);
  if (!match) {
    return;
  }

  const table = normalizeIdentifier(match[1]);
  const column = normalizeIdentifier(match[2]);
  const columns = schemas.get(table) ?? new Set();
  if (columns.has(column)) {
    fatal.push(`${file}: duplicate ADD COLUMN ${table}.${column}; move it into one migration only.`);
  }
  columns.add(column);
  schemas.set(table, columns);
}

function collectRenameTable(statement) {
  const match = statement.match(/^ALTER\s+TABLE\s+([`"\[]?\w+[`"\]]?)\s+RENAME\s+TO\s+([`"\[]?\w+[`"\]]?)$/iu);
  if (!match) {
    return;
  }

  const from = normalizeIdentifier(match[1]);
  const to = normalizeIdentifier(match[2]);
  const columns = schemas.get(from);
  if (!columns) {
    return;
  }

  schemas.set(to, new Set(columns));
  schemas.delete(from);
}

function splitTopLevelComma(body) {
  const chunks = [];
  let current = '';
  let depth = 0;
  let quote = null;

  for (let index = 0; index < body.length; index += 1) {
    const char = body[index];
    const next = body[index + 1];

    if (quote) {
      current += char;
      if (char === quote && next === quote) {
        current += next;
        index += 1;
        continue;
      }
      if (char === quote) {
        quote = null;
      }
      continue;
    }

    if (char === '\'' || char === '"') {
      quote = char;
      current += char;
      continue;
    }

    if (char === '(') {
      depth += 1;
    } else if (char === ')') {
      depth -= 1;
    }

    if (char === ',' && depth === 0) {
      chunks.push(current);
      current = '';
      continue;
    }

    current += char;
  }

  if (current.trim()) {
    chunks.push(current);
  }
  return chunks;
}

function findMatchingParen(text, openIndex) {
  let depth = 0;
  let quote = null;
  for (let index = openIndex; index < text.length; index += 1) {
    const char = text[index];
    const next = text[index + 1];

    if (quote) {
      if (char === quote && next === quote) {
        index += 1;
        continue;
      }
      if (char === quote) {
        quote = null;
      }
      continue;
    }

    if (char === '\'' || char === '"') {
      quote = char;
      continue;
    }

    if (char === '(') {
      depth += 1;
    } else if (char === ')') {
      depth -= 1;
      if (depth === 0) {
        return index;
      }
    }
  }
  return -1;
}

function normalizeIdentifier(identifier) {
  return identifier.replace(/^[`"\[]|[`"\]]$/gu, '').toLowerCase();
}

function isTableConstraint(token) {
  return token === 'primary'
    || token === 'foreign'
    || token === 'unique'
    || token === 'check'
    || token === 'constraint';
}
