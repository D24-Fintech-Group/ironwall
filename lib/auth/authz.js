'use strict';

/**
 * Authorization signals the firewall can see without knowing the application's data model.
 *
 * It cannot say who owns record 4711: only the application knows that. It can say that one
 * client asked for records 4711, 4712, 4713 and was refused each time, that a request body
 * sets `role` on the account that sent it, or that the tenant named in the path is not the
 * tenant the caller is signed in to. Those are reported, never refused: a right answer here
 * needs the application, and a wrong one would lock out a legitimate administrator.
 */

const NUMERIC = /^\d{1,18}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Field names that hand out power. Compared after case folding and separator stripping. */
const PRIVILEGE_FIELDS = new Set([
  'role', 'roles', 'isadmin', 'admin', 'issuperuser', 'superuser', 'isstaff', 'staff', 'permission',
  'permissions', 'scope', 'scopes', 'grant', 'grants', 'privilege', 'privileges', 'acl', 'accesslevel',
  'userlevel', 'level', 'group', 'groups', 'capability', 'capabilities', 'isowner', 'owner', 'verified',
  'isverified', 'emailverified', 'plan', 'tier', 'entitlements'
]);

/** Where a tenant is usually named. */
const TENANT_FIELDS = new Set(['tenant', 'tenantid', 'org', 'orgid', 'organisation', 'organization',
  'organisationid', 'organizationid', 'account', 'accountid', 'workspace', 'workspaceid', 'company', 'companyid']);

const TENANT_SEGMENT = new Set(['t', 'tenant', 'tenants', 'org', 'orgs', 'organisation', 'organisations',
  'organization', 'organizations', 'workspace', 'workspaces', 'company', 'companies', 'account', 'accounts']);

function fold(name) {
  let out = '';
  for (let i = 0; i < name.length && i < 48; i++) {
    const c = name.charCodeAt(i);
    if (c === 95 || c === 45 || c === 46 || c === 32) continue;
    out += c >= 65 && c <= 90 ? name[i].toLowerCase() : name[i];
  }
  return out;
}

/**
 * The last numeric identifier in a path, and the route it sits on with the identifier taken
 * out, so that /orders/41 and /orders/42 are one series.
 * @returns {null|{series: string, id: number}}
 */
function numericId(pathLower, method) {
  const parts = pathLower.split('/');
  let id = -1;
  let at = -1;
  for (let i = parts.length - 1; i >= 0 && i >= parts.length - 24; i--) {
    const p = parts[i];
    if (p.length !== 0 && p.length <= 18 && NUMERIC.test(p)) { id = Number(p); at = i; break; }
  }
  if (at === -1 || !isFinite(id)) return null;
  parts[at] = ':n';
  return { series: method + ' ' + parts.slice(0, 24).join('/'), id };
}

/** Identifiers in the path that could name somebody else's record. */
function pathIdentifiers(pathLower) {
  const out = [];
  const parts = pathLower.split('/');
  for (let i = 0; i < parts.length && i < 24 && out.length < 6; i++) {
    const p = parts[i];
    if (p.length === 0) continue;
    if (NUMERIC.test(p) || UUID.test(p)) out.push({ value: p, parent: i > 0 ? parts[i - 1] : '' });
  }
  return out;
}

/** The privilege fields a body sets, at the top level or one level down. Names only. */
function privilegeFields(obj, limit) {
  const out = [];
  scan(obj, 0, out, limit);
  return out;
}

function scan(obj, depth, out, limit) {
  // The depth bound covers arrays too: a body of nested arrays is the cheapest way to drive
  // this into a RangeError, which would silently skip every auth check on the request.
  if (obj === null || typeof obj !== 'object' || out.length >= limit || depth > 8) return;
  if (Array.isArray(obj)) {
    for (let i = 0; i < obj.length && i < 20 && out.length < limit; i++) scan(obj[i], depth + 1, out, limit);
    return;
  }
  const keys = Object.keys(obj);
  for (let i = 0; i < keys.length && i < 60 && out.length < limit; i++) {
    const k = keys[i];
    const v = obj[k];
    if (PRIVILEGE_FIELDS.has(fold(k)) && (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean')) {
      if (out.indexOf(k) === -1) out.push(k.length > 32 ? k.slice(0, 32) : k);
    } else if (depth < 2 && v !== null && typeof v === 'object') scan(v, depth + 1, out, limit);
  }
}

/** The tenant a request names in its path, '' when it names none. */
function tenantInPath(pathLower) {
  const parts = pathLower.split('/');
  for (let i = 0; i + 1 < parts.length && i < 12; i++) {
    if (parts[i].length !== 0 && TENANT_SEGMENT.has(parts[i])) {
      const v = parts[i + 1];
      if (v.length !== 0 && v.length <= 64) return v;
    }
  }
  return '';
}

/** The tenant a request names in its query or body, '' when it names none. */
function tenantInFields(obj) {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) return '';
  const keys = Object.keys(obj);
  for (let i = 0; i < keys.length && i < 60; i++) {
    const v = obj[keys[i]];
    if ((typeof v === 'string' && v.length !== 0 && v.length <= 64) || typeof v === 'number') {
      if (TENANT_FIELDS.has(fold(keys[i]))) return String(v).toLowerCase();
    }
  }
  return '';
}

module.exports = { numericId, pathIdentifiers, privilegeFields, tenantInPath, tenantInFields, fold, PRIVILEGE_FIELDS };
