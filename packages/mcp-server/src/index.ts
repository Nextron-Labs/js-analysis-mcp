#!/usr/bin/env node
// jsa MCP server over stdio. stdout carries protocol messages only: nothing else may write to it.
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createServer } from './server.ts';

// Anything that tries to print to stdout would corrupt the protocol stream: send console output to stderr.
console.log = console.info = console.debug = (...args: unknown[]) => console.error(...args);

const { server, store } = createServer();
await server.connect(new StdioServerTransport());
console.error(`jsa MCP server ready (store: ${store.dir})`);
