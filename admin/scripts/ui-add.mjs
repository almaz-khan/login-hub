#!/usr/bin/env node
// @ts-nocheck
// Adds shadcn-svelte components (https://shadcn-svelte.com/docs/components):
//
//   npm run ui:add button dialog …
//
// The shadcn-svelte CLI looks for $lib in tsconfig.json's paths, which this app doesn't have (it
// imports #lib, package.json's imports), and it writes $lib imports. So: give tsconfig a $lib path
// for the CLI's run, put it back, and turn the new files' $lib imports into #lib ones.

import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const names = process.argv.slice(2);
const tsconfig = readFileSync('tsconfig.json', 'utf8');
const withLib = JSON.parse(tsconfig);
withLib.compilerOptions = { ...withLib.compilerOptions, paths: { $lib: ['./src/lib'], '$lib/*': ['./src/lib/*'] } };
writeFileSync('tsconfig.json', JSON.stringify(withLib, null, '\t'));
try {
	execFileSync('npx', ['shadcn-svelte@latest', 'add', '-y', ...names], { stdio: 'inherit' });
} finally {
	writeFileSync('tsconfig.json', tsconfig);
}
fixImports('src/lib/components/ui');

/** $lib/x.js → #lib/x.js */
function fixImports(dir) {
	for (const name of readdirSync(dir)) {
		const path = join(dir, name);
		if (statSync(path).isDirectory()) fixImports(path);
		else if (/\.(svelte|ts)$/.test(name)) {
			const s = readFileSync(path, 'utf8');
			const t = s.replace(/(["'])\$lib\//g, '$1#lib/');
			if (t !== s) writeFileSync(path, t);
		}
	}
}
