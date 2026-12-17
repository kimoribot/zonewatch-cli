#!/usr/bin/env node
'use strict';

const { main } = require('../src/cli');

main({ argv: process.argv.slice(2) }).then(
  (code) => {
    process.exitCode = code;
  },
  (err) => {
    console.error(`zonewatch: ${err && err.message ? err.message : err}`);
    process.exitCode = 2;
  },
);
