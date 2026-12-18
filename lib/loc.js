'use strict';

/** Where in a request a value came from. Rules declare the locations they apply to. */
const LOC = {
  PATH: 1,     // decoded URL path
  QUERY: 2,    // query-string values
  HEADER: 4,   // header values
  COOKIE: 8,   // cookie values
  BODY: 16,    // body values (JSON strings, form fields, raw text)
  NAME: 32,    // parameter, field and JSON key names
  FILE: 64,    // upload file names
  WS: 128      // WebSocket message content
};
LOC.ALL = 255;
/** Locations where a line break never belongs. */
LOC.LINE = LOC.PATH | LOC.QUERY | LOC.HEADER | LOC.COOKIE | LOC.NAME | LOC.FILE;
/** Free text typed by people: where natural language shows up. */
LOC.TEXT = LOC.BODY | LOC.WS | LOC.QUERY;

const LOC_NAMES = { 1: 'path', 2: 'query', 4: 'header', 8: 'cookie', 16: 'body', 32: 'name', 64: 'filename', 128: 'websocket' };

module.exports = { LOC, LOC_NAMES };
