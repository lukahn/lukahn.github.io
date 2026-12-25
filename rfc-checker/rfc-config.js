/*
 * rfc-config.js - local-only OpenSSL configuration parser and RFC-oriented checker.
 *
 * Parses config(5) syntax and validates active [req], [CA_default], DN, policy
 * and X.509v3 extension sections. Commented examples are ignored. It validates
 * the OpenSSL extension grammar and the RFC 5280 criticality/value rules that
 * the configuration will cause OpenSSL to encode; it does not run OpenSSL.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(require('./rfc-core.js'));
  } else {
    root.RfcCheckerConfig = factory(root.RfcCheckerCore);
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function (core) {
  'use strict';

  const MAX_CONFIG_CHARS = 1024 * 1024;

  function createReportCompat(kind, title) {
    if (core.createReport) return core.createReport(kind, title);
    return { kind, title, findings: [], overview: [], limitations: [], coverage: [], summary: { pass: 0, warn: 0, fail: 0, info: 0 } };
  }
  function addFindingCompat(report, severity, code, title, detail, opts) {
    if (core.addFinding) return core.addFinding(report, severity, code, title, detail, opts || {});
    report.findings.push({ severity, code, title, detail: detail || '', rfc: (opts && opts.rfc) || '', remediation: (opts && opts.remediation) || '', location: (opts && opts.location) || '' });
  }
  function addOverviewCompat(report, label, value) {
    if (core.addOverview) return core.addOverview(report, label, value);
    report.overview.push({ label, value: value === undefined || value === null ? '' : String(value) });
  }
  function finalizeCompat(report) {
    if (core.finalizeReport) return core.finalizeReport(report);
    report.summary = { pass: 0, warn: 0, fail: 0, info: 0 };
    for (const f of report.findings) if (Object.prototype.hasOwnProperty.call(report.summary, f.severity)) report.summary[f.severity]++;
    return report;
  }

  const EXTENSION_KEYS = new Set([
    'basicconstraints', 'keyusage', 'extendedkeyusage', 'subjectkeyidentifier', 'authoritykeyidentifier',
    'subjectaltname', 'issueraltname', 'authorityinfoaccess', 'subjectinfoaccess',
    'crldistributionpoints', 'freshestcrl', 'issuingdistributionpoint', 'certificatepolicies',
    'policyconstraints', 'policymappings', 'inhibitanypolicy', 'nameconstraints',
    'nocheck', 'tlsfeature', 'proxycertinfo', 'nscerttype', 'nscomment', 'nsbaseurl',
    'nsrevocationurl', 'nscarevocationurl', 'nsrenewalurl', 'nscapolicyurl', 'nssslservername',
  ]);

  const EXT_NAMES = {
    basicconstraints: 'basicConstraints',
    keyusage: 'keyUsage',
    extendedkeyusage: 'extendedKeyUsage',
    subjectkeyidentifier: 'subjectKeyIdentifier',
    authoritykeyidentifier: 'authorityKeyIdentifier',
    subjectaltname: 'subjectAltName',
    issueraltname: 'issuerAltName',
    authorityinfoaccess: 'authorityInfoAccess',
    subjectinfoaccess: 'subjectInfoAccess',
    crldistributionpoints: 'crlDistributionPoints',
    freshestcrl: 'freshestCRL',
    issuingdistributionpoint: 'issuingDistributionPoint',
    certificatepolicies: 'certificatePolicies',
    policyconstraints: 'policyConstraints',
    policymappings: 'policyMappings',
    inhibitanypolicy: 'inhibitAnyPolicy',
    nameconstraints: 'nameConstraints',
    nocheck: 'noCheck',
    tlsfeature: 'tlsfeature',
    proxycertinfo: 'proxyCertInfo',
    nscerttype: 'nsCertType',
    nscomment: 'nsComment',
    nsbaseurl: 'nsBaseUrl',
    nsrevocationurl: 'nsRevocationUrl',
    nscarevocationurl: 'nsCaRevocationUrl',
    nsrenewalurl: 'nsRenewalUrl',
    nscapolicyurl: 'nsCaPolicyUrl',
    nssslservername: 'nsSslServerName',
  };

  const KNOWN_DN_ATTRS = new Set([
    'c', 'countryname', 'st', 'stateorprovincename', 'l', 'localityname', 'o', 'organizationname',
    'ou', 'organizationalunitname', 'cn', 'commonname', 'emailaddress', 'serialnumber', 'dc', 'domaincomponent',
    'uid', 'userid', 'uniqueidentifier', 'givenname', 'gn', 'surname', 'sn', 'initials', 'generationqualifier',
    'title', 'description', 'name', 'pseudonym', 'dnqualifier', 'businesscategory', 'street', 'streetaddress',
    'postalcode', 'postaladdress', 'jurisdictionc', 'jurisdictionst', 'jurisdictionl',
    'organizationidentifier', 'x500uniqueidentifier', 'unstructuredname', 'unstructuredaddress', 'challengepassword',
    'nameassigner', 'partyname', 'documenttitle', 'homepostaladdress', 'personaltitle', 'friendlycountryname',
  ]);

  const KEY_USAGE_SYNONYMS = {
    digitalsignature: 'digitalSignature',
    nonrepudiation: 'nonRepudiation',
    contentcommitment: 'nonRepudiation',
    keyencipherment: 'keyEncipherment',
    dataencipherment: 'dataEncipherment',
    keyagreement: 'keyAgreement',
    keycertsign: 'keyCertSign',
    crlsign: 'cRLSign',
    encipheronly: 'encipherOnly',
    decipheronly: 'decipherOnly',
  };

  const EKU_SYNONYMS = {
    serverauth: '1.3.6.1.5.5.7.3.1',
    clientauth: '1.3.6.1.5.5.7.3.2',
    codesigning: '1.3.6.1.5.5.7.3.3',
    emailprotection: '1.3.6.1.5.5.7.3.4',
    timestamping: '1.3.6.1.5.5.7.3.8',
    ocspsigning: '1.3.6.1.5.5.7.3.9',
    ipseccike: '1.3.6.1.5.5.7.3.17',
    ipsecike: '1.3.6.1.5.5.7.3.17',
    mscodeind: '1.3.6.1.4.1.311.2.1.21',
    mscodecom: '1.3.6.1.4.1.311.2.1.22',
    msctlsign: '1.3.6.1.4.1.311.10.3.1',
    msefs: '1.3.6.1.4.1.311.10.3.4',
    anyextendedkeyusage: '2.5.29.37.0',
  };

  const ACCESS_METHODS = {
    ocsp: '1.3.6.1.5.5.7.48.1',
    caissuers: '1.3.6.1.5.5.7.48.2',
    ad_timestamping: '1.3.6.1.5.5.7.48.3',
    ad_dvcs: '1.3.6.1.5.5.7.48.4',
    carepository: '1.3.6.1.5.5.7.48.5',
    timestamping: '1.3.6.1.5.5.7.48.3',
  };

  const REASON_NAMES = new Set([
    'unused', 'keycompromise', 'cacompromise', 'affiliationchanged', 'superseded',
    'cessationofoperation', 'certificatehold', 'privilegewitheld', 'privilegewithdrawn', 'aacompromise',
  ]);
  const REASON_CANON = {
    unused: 'unused', keycompromise: 'keyCompromise', cacompromise: 'CACompromise',
    affiliationchanged: 'affiliationChanged', superseded: 'superseded',
    cessationofoperation: 'cessationOfOperation', certificatehold: 'certificateHold',
    privilegewithdrawn: 'privilegeWithdrawn', aacompromise: 'AACompromise',
  };

  const NAME_OPT_OPTIONS = new Set([
    'compat', 'rfc2253', 'oneline', 'multiline', 'esc_2253', 'esc_2254', 'esc_ctrl', 'esc_msb',
    'use_quote', 'utf8', 'ignore_type', 'show_type', 'dump_der', 'dump_nostr', 'dump_all',
    'dump_unknown', 'sep_comma_plus', 'sep_comma_plus_space', 'sep_semi_plus_space', 'sep_multiline',
    'dn_rev', 'nofname', 'sname', 'lname', 'oid', 'align', 'space_eq', 'ca_default',
  ]);
  const CERT_OPT_OPTIONS = new Set([
    'ca_default', 'compatible', 'no_header', 'no_version', 'no_serial', 'no_signame', 'no_validity',
    'no_subject', 'no_issuer', 'no_pubkey', 'no_sigdump', 'no_aux', 'no_extensions', 'ext_default',
    'ext_error', 'ext_parse', 'ext_dump',
  ]);

  // ---------------------------------------------------------------------------
  // config(5) parser
  // ---------------------------------------------------------------------------

  function stripComment(line) {
    let quote = null;
    let escaped = false;
    let out = '';
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (escaped) {
        out += ch;
        escaped = false;
        continue;
      }
      if (ch === '\\') {
        out += ch;
        escaped = true;
        continue;
      }
      if (quote) {
        out += ch;
        if (ch === quote) quote = null;
        continue;
      }
      if (ch === '#') break;
      if (ch === '"' || ch === "'") {
        quote = ch;
        out += ch;
        continue;
      }
      out += ch;
    }
    return out;
  }

  function hasContinuation(line) {
    let count = 0;
    for (let i = line.length - 1; i >= 0 && line[i] === '\\'; i--) count++;
    return count % 2 === 1;
  }

  function unescapeValue(value) {
    return value.replace(/\\([nrtb\\"'])/g, (m, c) => {
      if (c === 'n') return '\n';
      if (c === 'r') return '\r';
      if (c === 't') return '\t';
      if (c === 'b') return '\b';
      return c;
    });
  }

  function unquoteValue(raw) {
    const value = String(raw == null ? '' : raw).trim();
    if (value.length >= 2) {
      const first = value[0];
      const last = value[value.length - 1];
      if ((first === '"' || first === "'") && first === last) return unescapeValue(value.slice(1, -1));
    }
    return unescapeValue(value);
  }

  function splitList(value) {
    const out = [];
    let quote = null;
    let escaped = false;
    let current = '';
    for (let i = 0; i < value.length; i++) {
      const ch = value[i];
      if (escaped) {
        current += ch;
        escaped = false;
        continue;
      }
      if (ch === '\\') {
        current += ch;
        escaped = true;
        continue;
      }
      if (quote) {
        current += ch;
        if (ch === quote) quote = null;
        continue;
      }
      if (ch === '"' || ch === "'") {
        quote = ch;
        current += ch;
        continue;
      }
      if (ch === ',') {
        out.push(unquoteValue(current));
        current = '';
        continue;
      }
      current += ch;
    }
    out.push(unquoteValue(current));
    return out.map((s) => s.trim()).filter((s) => s.length > 0);
  }

  function splitFirst(value, delimiter) {
    const idx = value.indexOf(delimiter);
    if (idx < 0) return null;
    return [value.slice(0, idx).trim(), value.slice(idx + delimiter.length).trim()];
  }

  function parseIntStrict(value) {
    if (!/^-?\d+$/.test(String(value).trim())) return null;
    const n = Number(value);
    return Number.isSafeInteger(n) ? n : null;
  }

  function isHexBytes(value) {
    const clean = String(value).replace(/[:\s]/g, '');
    return clean.length > 0 && clean.length % 2 === 0 && /^[0-9A-Fa-f]+$/.test(clean);
  }

  function ascii(value) {
    return String(value == null ? '' : value).trim();
  }

  function parseOpenSslConfig(text) {
    const parsed = {
      text: String(text == null ? '' : text),
      sections: new Map(),
      sectionOrder: [],
      directives: [],
      errors: [],
      warnings: [],
      lines: [],
    };
    if (parsed.text.length > MAX_CONFIG_CHARS) {
      parsed.errors.push({ line: 0, message: `configuration exceeds ${MAX_CONFIG_CHARS} character limit` });
      return parsed;
    }
    const rawLines = parsed.text.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n').split('\n');
    const logical = [];
    for (let i = 0; i < rawLines.length; i++) {
      let line = rawLines[i];
      const startLine = i + 1;
      while (hasContinuation(line) && i + 1 < rawLines.length) {
        line = line.slice(0, -1) + rawLines[++i];
      }
      logical.push({ line, lineNo: startLine });
    }

    function ensureSection(name, line) {
      if (!parsed.sections.has(name)) {
        const section = { name, line, assignments: [], byName: new Map(), directives: [], duplicateHeader: false };
        parsed.sections.set(name, section);
        parsed.sectionOrder.push(name);
      } else if (name !== '' && line > 0) {
        parsed.sections.get(name).duplicateHeader = true;
      }
      return parsed.sections.get(name);
    }
    ensureSection('', 0);

    let current = parsed.sections.get('');
    const sectionRe = /^\[\s*([^\]]*?)\s*\]$/;
    const directiveRe = /^\.(include|pragma)(?:\s*=\s*|\s+|$)(.*)$/i;
    const assignEqRe = /^([A-Za-z0-9_.+*\/-]+)\s*=\s*(.*)$/;
    const assignWsRe = /^([A-Za-z0-9_.+*\/-]+)\s+(.+)$/;

    for (const entry of logical) {
      const stripped = stripComment(entry.line).trim();
      if (!stripped) continue;
      parsed.lines.push({ lineNo: entry.lineNo, text: entry.line });
      const secMatch = sectionRe.exec(stripped);
      if (secMatch) {
        const name = secMatch[1].trim();
        if (!/^[A-Za-z0-9_]+$/.test(name)) {
          parsed.errors.push({ line: entry.lineNo, message: `invalid section name [${name}] (allowed: letters, digits, underscore)` });
        }
        if (parsed.sections.has(name) && name !== '' && parsed.sections.get(name).line > 0) {
          parsed.warnings.push({ line: entry.lineNo, message: `duplicate section [${name}]; assignments are merged and later values win` });
        }
        current = ensureSection(name, entry.lineNo);
        continue;
      }
      const dirMatch = directiveRe.exec(stripped);
      if (dirMatch) {
        const directive = { kind: dirMatch[1].toLowerCase(), arg: dirMatch[2].trim(), line: entry.lineNo, section: current.name };
        parsed.directives.push(directive);
        current.directives.push(directive);
        continue;
      }
      let assignMatch = assignEqRe.exec(stripped);
      if (!assignMatch) {
        assignMatch = assignWsRe.exec(stripped);
        if (assignMatch) parsed.warnings.push({ line: entry.lineNo, message: `assignment "${assignMatch[1]}" is missing "="; OpenSSL may accept whitespace-separated names` });
      }
      if (!assignMatch) {
        parsed.errors.push({ line: entry.lineNo, message: `unrecognised line: ${stripped.slice(0, 80)}` });
        continue;
      }
      const name = assignMatch[1];
      const rawValue = assignMatch[2].trim();
      const assignment = { name, rawValue, value: unquoteValue(rawValue), line: entry.lineNo, section: current.name };
      current.assignments.push(assignment);
      if (current.byName.has(name)) {
        parsed.warnings.push({ line: entry.lineNo, message: `duplicate assignment "${name}" in [${current.name || 'default'}]; the later value overrides line ${current.byName.get(name).line}` });
      }
      current.byName.set(name, assignment);
    }
    return parsed;
  }

  function getAssignment(parsed, sectionName, name) {
    const section = parsed.sections.get(sectionName);
    return section ? section.byName.get(name) || null : null;
  }

  function expandVariables(raw, parsed, sectionName, depth = 0) {
    if (depth > 8) return raw;
    return String(raw).replace(/\$\{([^}]+)\}|\$([A-Za-z0-9_]+)/g, (match, braced, plain) => {
      const ref = braced || plain;
      if (!ref || ref.startsWith('ENV::')) return match;
      let sec = sectionName;
      let key = ref;
      const idx = ref.indexOf('::');
      if (idx >= 0) {
        sec = ref.slice(0, idx);
        key = ref.slice(idx + 2);
      }
      let assign = getAssignment(parsed, sec, key);
      if (!assign && sec === sectionName) assign = getAssignment(parsed, '', key);
      if (!assign) return match;
      return expandVariables(assign.rawValue, parsed, sec, depth + 1);
    });
  }

  function collectAliases(report, parsed) {
    const aliases = new Map();
    const oidSecAssign = getAssignment(parsed, '', 'oid_section') || getAssignment(parsed, 'req', 'oid_section');
    if (!oidSecAssign) return aliases;
    const oidSection = parsed.sections.get(oidSecAssign.value);
    if (!oidSection) {
      addFindingCompat(report, 'fail', 'CFG-OID-SECTION', 'oid_section names a missing section', `[oid_section] references [${oidSecAssign.value}], which does not exist.`, { rfc: 'OpenSSL config(5) / OID registration', location: `line ${oidSecAssign.line}` });
      return aliases;
    }
    for (const assign of oidSection.assignments) {
      const expanded = unquoteValue(expandVariables(assign.rawValue, parsed, oidSection.name));
      if (!core.isOid(expanded)) {
        addFindingCompat(report, 'fail', 'CFG-OID-ALIAS', 'OID alias is not a numeric OID', `${assign.name} = ${assign.rawValue} expands to ${JSON.stringify(expanded)}; expected dotted numeric OID.`, { rfc: 'OpenSSL config(5) / OID registration', location: `[${oidSection.name}] line ${assign.line}` });
        continue;
      }
      if (aliases.has(assign.name)) {
        addFindingCompat(report, 'warn', 'CFG-OID-DUP', 'Duplicate OID alias', `${assign.name} is redefined; the later value wins.`, { rfc: 'OpenSSL config(5)', location: `[${oidSection.name}] line ${assign.line}` });
      }
      aliases.set(assign.name, expanded);
    }
    const oidFile = getAssignment(parsed, '', 'oid_file');
    if (oidFile) addFindingCompat(report, 'info', 'CFG-OID-FILE', 'External oid_file not read by this browser checker', `An oid_file (${oidFile.value}) is configured. Its aliases are not available to the local browser checker; ensure aliases needed by this config are in oid_section or expand the referenced file.`, { rfc: 'OpenSSL config(5)', location: `line ${oidFile.line}` });
    return aliases;
  }

  function resolveOidToken(token, aliases) {
    const t = ascii(token);
    if (core.isOid(t)) return t;
    if (aliases.has(t)) return aliases.get(t);
    const lower = t.toLowerCase();
    for (const [k, v] of aliases) if (k.toLowerCase() === lower) return v;
    const named = {
      'anypolicy': '2.5.29.32.0',
      'anyextendedkeyusage': '2.5.29.37.0',
      'serverauth': '1.3.6.1.5.5.7.3.1',
      'clientauth': '1.3.6.1.5.5.7.3.2',
      'codesigning': '1.3.6.1.5.5.7.3.3',
      'emailprotection': '1.3.6.1.5.5.7.3.4',
      'timestamping': '1.3.6.1.5.5.7.3.8',
      'ocspsigning': '1.3.6.1.5.5.7.3.9',
      'ipsecike': '1.3.6.1.5.5.7.3.17',
    };
    return named[lower] || null;
  }

  function addCfg(report, severity, code, title, detail, rfc, location, remediation) {
    addFindingCompat(report, severity, code, title, detail, { rfc: rfc || '', location: location || '', remediation: remediation || '' });
  }

  function leadingCritical(raw) {
    const value = String(raw || '').trim();
    if (/^critical\s*$/i.test(value)) return { critical: true, rest: '' };
    const m = /^critical\s*,\s*([\s\S]*)$/i.exec(value);
    if (m) return { critical: true, rest: m[1].trim() };
    return { critical: false, rest: value };
  }

  function sectionReference(value) {
    const v = ascii(value);
    if (v.startsWith('@')) return v.slice(1).trim();
    return null;
  }

  function locate(sectionName, line) {
    return `[${sectionName || 'default'}] line ${line}`;
  }

  // ---------------------------------------------------------------------------
  // Config validation helpers
  // ---------------------------------------------------------------------------

  function isKnownDnAttr(name, aliases) {
    let n = name;
    if (/^\d+\./.test(n)) n = n.replace(/^\d+\./, '');
    if (n === '') return false;
    if (KNOWN_DN_ATTRS.has(n.toLowerCase())) return true;
    if (core.isOid(n)) return true;
    if (aliases && aliases.has(n)) return true;
    return false;
  }

  function validateDnSection(report, parsed, sectionName, promptMode, context, aliases) {
    const section = parsed.sections.get(sectionName);
    const loc = (line) => locate(sectionName, line);
    if (!section) {
      addCfg(report, 'fail', 'CFG-DN-SECTION', `${context}: distinguished_name section [${sectionName}] is missing`, 'Create the section or correct the reference.', 'OpenSSL req(1) / config(5)', '');
      return;
    }
    if (section.assignments.length === 0) {
      addCfg(report, 'warn', 'CFG-DN-EMPTY', `${context}: DN section [${sectionName}] has no active fields`, 'An empty DN section produces an empty subject unless values are supplied on the command line.', 'RFC 5280 §4.1.2.6', locate(sectionName, section.line));
      return;
    }
    const seen = new Map();
    for (const assign of section.assignments) {
      let field = assign.name;
      let suffix = null;
      if (promptMode) {
        const m = /^(.*?)(_default|_min|_max)$/.exec(field);
        if (m) { field = m[1]; suffix = m[2]; }
        if (!isKnownDnAttr(field, aliases)) addCfg(report, 'fail', 'CFG-DN-FIELD', `${context}: unknown DN field "${field}"`, 'Use a known X.500 attribute, a numeric OID, or an alias registered in the early [oid_section].', 'RFC 5280 §4.1.2.4', loc(assign.line));
        if (suffix === '_min' || suffix === '_max') {
          const n = parseIntStrict(assign.value);
          if (n === null || n < 0) addCfg(report, 'fail', 'CFG-DN-MINMAX', `${context}: ${assign.name} must be a non-negative integer`, `Got ${JSON.stringify(assign.value)}.`, 'OpenSSL req(1)', loc(assign.line));
        }
        if (!suffix && assign.rawValue.length === 0) addCfg(report, 'fail', 'CFG-DN-PROMPT', `${context}: empty prompt text for "${field}"`, 'With prompt=yes each field needs a prompt; set *_default for a blank answer.', 'OpenSSL req(1)', loc(assign.line));
      } else {
        if (/_default$|_min$|_max$/.test(field)) addCfg(report, 'warn', 'CFG-DN-PROMPT-MODE', `${context}: "${field}" is prompt-mode syntax but prompt=no`, 'With prompt=no, values are read directly; *_default/_min/_max keys are treated as field names and will fail.', 'OpenSSL req(1) / config(5)', loc(assign.line));
        if (!isKnownDnAttr(field, aliases)) addCfg(report, 'fail', 'CFG-DN-FIELD', `${context}: unknown DN field "${field}"`, 'Use a known X.500 attribute, a numeric OID, or an alias registered in the early [oid_section].', 'RFC 5280 §4.1.2.4', loc(assign.line));
        const baseKey = field.replace(/^\d+\./, '').toLowerCase();
        if (seen.has(baseKey) && !/^\d+\./.test(field) && !/^\d+\./.test(seen.get(baseKey))) {
          addCfg(report, 'warn', 'CFG-DN-REPEAT', `${context}: repeated unnumbered DN field "${field}"`, 'A repeated unqualified field overwrites the earlier value; number repeats as 1.OU, 2.OU (or 1.DC, 2.DC).', 'OpenSSL config(5)', loc(assign.line));
        }
        if (!/^\d+\./.test(field)) seen.set(baseKey, field);
        if (assign.value.length === 0) addCfg(report, 'fail', 'CFG-DN-VALUE', `${context}: empty DN value for "${assign.name}"`, 'With prompt=no values must be supplied in the config or on the command line.', 'OpenSSL req(1)', loc(assign.line));
        const base = field.replace(/^\d+\./, '');
        if (base.toLowerCase() === 'c' || base.toLowerCase() === 'countryname') {
          if (!/^[A-Za-z]{2}$/.test(assign.value)) addCfg(report, 'fail', 'RFC5280-4.1.2.4-C', `${context}: countryName must be two characters`, `Value ${JSON.stringify(assign.value)} violates the PrintableString SIZE(2) rule.`, 'RFC 5280 §4.1.2.4, Appendix A', loc(assign.line));
        }
        if (base.toLowerCase() === 'emailaddress' && !core.validMailbox(assign.value)) addCfg(report, 'warn', 'CFG-DN-EMAIL', `${context}: emailAddress value looks malformed`, JSON.stringify(assign.value), 'RFC 5280 §4.1.2.6', loc(assign.line));
      }
    }
    addCfg(report, 'pass', 'CFG-DN-OK', `${context}: DN section [${sectionName}] parsed`, `${section.assignments.length} active attribute assignment(s) in ${promptMode ? 'prompt' : 'direct'} mode.`, 'RFC 5280 §4.1.2.4', locate(sectionName, section.line));
  }

  function getEffectiveValue(parsed, sectionName, key) {
    const assign = getAssignment(parsed, sectionName, key);
    return assign ? unquoteValue(expandVariables(assign.rawValue, parsed, sectionName)) : null;
  }

  function validateReqSection(report, parsed, req, aliases) {
    if (!req) return;
    const loc = (line) => `[req] line ${line}`;
    const get = (k) => getAssignment(parsed, 'req', k);
    const promptAssign = get('prompt');
    const promptMode = promptAssign ? !/^no$/i.test(unquoteValue(expandVariables(promptAssign.rawValue, parsed, 'req'))) : true;
    for (const [key, allowed] of [
      ['prompt', ['yes', 'no']],
      ['utf8', ['yes', 'no']],
      ['encrypt_key', ['yes', 'no']],
      ['encrypt_rsa_key', ['yes', 'no']],
    ]) {
      const a = get(key);
      if (a) {
        const v = unquoteValue(expandVariables(a.rawValue, parsed, 'req')).toLowerCase();
        if (!allowed.includes(v)) addCfg(report, 'fail', 'CFG-REQ-BOOL', `[req] ${key} must be ${allowed.join(' or ')}`, `Got ${JSON.stringify(v)}.`, 'OpenSSL req(1)', loc(a.line));
      }
    }
    const sm = get('string_mask');
    if (sm) {
      const v = unquoteValue(expandVariables(sm.rawValue, parsed, 'req'));
      if (!['utf8only', 'pkix', 'nombstr', 'default'].includes(v) && !/^MASK:[0-9A-Fa-f]+$/.test(v)) addCfg(report, 'fail', 'CFG-REQ-MASK', '[req] string_mask value is not recognised', `Got ${JSON.stringify(v)}; expected utf8only, pkix, nombstr, default, or MASK:hex.`, 'OpenSSL req(1)', loc(sm.line));
    }
    const bits = get('default_bits');
    if (bits) {
      const n = parseIntStrict(bits.value);
      if (n === null || n < 512) addCfg(report, 'fail', 'CFG-REQ-BITS', '[req] default_bits must be an integer >= 512', `Got ${JSON.stringify(bits.value)}.`, 'OpenSSL req(1)', loc(bits.line));
    }
    const dnRef = get('distinguished_name');
    if (dnRef) validateDnSection(report, parsed, dnRef.value, promptMode, 'req', aliases);
    else if (req.byName.has('distinguished_name') === false) addCfg(report, 'warn', 'CFG-REQ-DN', '[req] has no distinguished_name', 'openssl req needs a DN from config or -subj; add distinguished_name or supply -subj on the command line.', 'OpenSSL req(1)', `[req] line ${requestLine(req)}`);
    const attrs = get('attributes');
    if (attrs && !parsed.sections.has(attrs.value)) addCfg(report, 'fail', 'CFG-REQ-ATTR', '[req] attributes references missing section', `[${attrs.value}] does not exist.`, 'OpenSSL req(1)', loc(attrs.line));
    for (const key of ['req_extensions', 'x509_extensions']) {
      const a = get(key);
      if (a && !parsed.sections.has(a.value)) addCfg(report, 'fail', 'CFG-REQ-EXTREF', `[req] ${key} references missing section [${a.value}]`, 'Create the section or correct the name (commented-out sections do not exist).', 'OpenSSL req(1) / config(5)', loc(a.line));
    }
    if (get('oid_section')) addCfg(report, 'info', 'CFG-REQ-OID', '[req] contains oid_section', 'OpenSSL 4.1.1 reads oid_section from the unnamed/default section; keep it at the top of the file to be safe.', 'OpenSSL config(5)', loc(get('oid_section').line));
    for (const key of ['input_password', 'output_password']) {
      const a = get(key);
      if (a && !/^\$ENV::|^file:/.test(a.value)) addCfg(report, 'warn', 'CFG-REQ-PASSWORD', `[req] ${key} appears to contain a literal passphrase`, 'Prefer $ENV::NAME or file:path so the passphrase is not stored in the config.', 'Security hygiene', loc(a.line));
    }
    addCfg(report, 'pass', 'CFG-REQ-OK', '[req] section parsed', `${req.assignments.length} active directive(s)${promptMode ? ', prompt mode' : ', direct DN mode'}.`, 'OpenSSL req(1)', `[req] line ${requestLine(req)}`);
  }

  function requestLine(section) {
    return section.line || 0;
  }

  function validateCaSection(report, parsed, caSection, aliases) {
    if (!caSection) return;
    const locCa = (line) => `[ca] line ${line}`;
    const def = getAssignment(parsed, 'ca', 'default_ca');
    if (!def) {
      addCfg(report, 'fail', 'CFG-CA-DEFAULT', '[ca] has no default_ca', 'Set default_ca = CA_default (or the name of your CA section).', 'OpenSSL ca(1)', locCa(caSection.line));
      return;
    }
    for (const assign of caSection.assignments) {
      const k = assign.name.toLowerCase();
      if (k === 'default_ca') continue;
      if (k === 'preserve') {
        if (!/^(yes|no)$/i.test(assign.value)) addCfg(report, 'fail', 'CFG-CA-PRESERVE', '[ca] preserve must be yes or no', `Got ${JSON.stringify(assign.value)}.`, 'OpenSSL ca(1)', locCa(assign.line));
        else addCfg(report, 'pass', 'CFG-CA-PRESERVE-OK', '[ca] preserve is valid', `preserve = ${assign.value}`, 'OpenSSL ca(1)', locCa(assign.line));
      } else if (k === 'randfile') {
        addCfg(report, 'info', 'CFG-CA-RANDFILE', '[ca] RANDFILE is legacy', 'Retained for compatibility; the CSPRNG does not require it.', 'OpenSSL ca(1)', locCa(assign.line));
      } else if (k === 'msie_hack') {
        addCfg(report, 'info', 'CFG-CA-MSIE', '[ca] msie_hack is obsolete', 'The command-line option was removed in OpenSSL 4.0; do not rely on it.', 'OpenSSL ca(1)', locCa(assign.line));
      } else {
        addCfg(report, 'info', 'CFG-CA-UNKNOWN', `[ca] contains "${assign.name}"`, 'ca(1) reads default_ca, RANDFILE, preserve and msie_hack directly from [ca]; other keys may be ignored or have older-version behaviour.', 'OpenSSL ca(1)', locCa(assign.line));
      }
    }
    const caName = def.value;
    const ca = parsed.sections.get(caName);
    if (!ca) {
      addCfg(report, 'fail', 'CFG-CA-SECTION', `default_ca [${caName}] does not exist`, 'Create the CA database section or correct default_ca.', 'OpenSSL ca(1)', locCa(def.line));
      return;
    }
    const loc = (line) => locate(caName, line);
    const required = ['new_certs_dir', 'certificate', 'private_key', 'database', 'serial', 'policy', 'default_md'];
    for (const key of required) {
      const a = getAssignment(parsed, caName, key);
      if (!a) addCfg(report, 'fail', 'CFG-CA-REQUIRED', `[${caName}] is missing mandatory ${key}`, `openssl ca requires ${key} in the CA section (or an equivalent command-line option).`, 'OpenSSL ca(1)', loc(ca.line));
      else if (a.value.length === 0) addCfg(report, 'fail', 'CFG-CA-EMPTY', `[${caName}] ${key} is empty`, 'Provide a value.', 'OpenSSL ca(1)', loc(a.line));
      else addCfg(report, 'pass', 'CFG-CA-FIELD', `[${caName}] ${key} is set`, `${key} = ${a.value}`, 'OpenSSL ca(1)', loc(a.line));
    }
    if (!getAssignment(parsed, caName, 'default_days') && !getAssignment(parsed, caName, 'default_enddate')) {
      addCfg(report, 'fail', 'CFG-CA-VALIDITY', `[${caName}] has neither default_days nor default_enddate`, 'One of default_days or default_enddate must be present to certify certificates.', 'OpenSSL ca(1)', loc(ca.line));
    }
    for (const [key, min] of [['default_days', 1], ['default_crl_days', 0], ['default_crl_hours', 0]]) {
      const a = getAssignment(parsed, caName, key);
      if (a) {
        const n = parseIntStrict(a.value);
        if (n === null || n < min) addCfg(report, 'fail', 'CFG-CA-INT', `[${caName}] ${key} must be an integer >= ${min}`, `Got ${JSON.stringify(a.value)}.`, 'OpenSSL ca(1)', loc(a.line));
        else addCfg(report, 'pass', 'CFG-CA-INT-OK', `[${caName}] ${key} is valid`, `${key} = ${n}`, 'OpenSSL ca(1)', loc(a.line));
      }
    }
    for (const key of ['default_startdate', 'default_enddate']) {
      const a = getAssignment(parsed, caName, key);
      if (a && !/^(?:\d{12}|\d{14})Z$/.test(a.value)) addCfg(report, 'fail', 'CFG-CA-DATE', `[${caName}] ${key} has invalid date format`, `Got ${JSON.stringify(a.value)}; use YYMMDDHHMMSSZ or YYYYMMDDHHMMSSZ.`, 'OpenSSL ca(1)', loc(a.line));
    }
    const policyRef = getAssignment(parsed, caName, 'policy');
    if (policyRef) {
      const psec = parsed.sections.get(policyRef.value);
      if (!psec) addCfg(report, 'fail', 'CFG-CA-POLICY', `[${caName}] policy section [${policyRef.value}] is missing`, 'Create the policy section.', 'OpenSSL ca(1)', loc(policyRef.line));
      else {
        for (const rule of psec.assignments) {
          const v = ascii(rule.value).toLowerCase();
          if (!['match', 'supplied', 'optional'].includes(v)) addCfg(report, 'fail', 'CFG-CA-POLICYVAL', `[${policyRef.value}] ${rule.name} has invalid rule`, `Value ${JSON.stringify(rule.value)} must be match, supplied or optional.`, 'OpenSSL ca(1)', locate(policyRef.value, rule.line));
          if (!isKnownDnAttr(rule.name, aliases)) addCfg(report, 'warn', 'CFG-CA-POLICYFIELD', `[${policyRef.value}] policy names unknown DN attribute "${rule.name}"`, 'Unlisted/unknown fields may be dropped or mismatch subject fields.', 'OpenSSL ca(1)', locate(policyRef.value, rule.line));
        }
        addCfg(report, 'pass', 'CFG-CA-POLICY-OK', `[${caName}] policy [${policyRef.value}] parsed`, `${psec.assignments.length} rule(s).`, 'OpenSSL ca(1)', locate(caName, policyRef.line));
      }
    }
    for (const [key, allowed, required] of [['copy_extensions', ['none', 'copy', 'copyall'], false], ['unique_subject', ['yes', 'no'], false], ['email_in_dn', ['yes', 'no'], false], ['preserve', ['yes', 'no'], false]]) {
      const a = getAssignment(parsed, caName, key);
      if (a) {
        const v = ascii(a.value).toLowerCase();
        if (!allowed.includes(v)) addCfg(report, 'fail', 'CFG-CA-ENUM', `[${caName}] ${key} has invalid value`, `Got ${JSON.stringify(a.value)}; expected ${allowed.join(' | ')}.`, 'OpenSSL ca(1)', loc(a.line));
        else if (key === 'copy_extensions' && v === 'copyall') addCfg(report, 'warn', 'CFG-CA-COPYALL', `[${caName}] copy_extensions = copyall is risky`, 'A CSR could replace security-critical extensions (e.g. basicConstraints) unless the template also fixes them. Prefer none/copy.', 'RFC 5280 §4.2; OpenSSL ca(1) WARNINGS', loc(a.line));
        else if (key === 'preserve') addCfg(report, 'info', 'CFG-CA-PRESERVE-IGNORED', `[${caName}] preserve may be ignored by OpenSSL 4.1.1 here`, 'OpenSSL 4.1.1 reads preserve directly from [ca], not [CA_default].', 'OpenSSL ca(1)', loc(a.line));
        else addCfg(report, 'pass', 'CFG-CA-ENUM-OK', `[${caName}] ${key} is valid`, `${key} = ${v}`, 'OpenSSL ca(1)', loc(a.line));
      } else if (required) addCfg(report, 'fail', 'CFG-CA-ENUM-MISSING', `[${caName}] ${key} is missing`, 'Required value is missing.', 'OpenSSL ca(1)', loc(ca.line));
    }
    for (const [key, opts] of [['name_opt', NAME_OPT_OPTIONS], ['cert_opt', CERT_OPT_OPTIONS]]) {
      const a = getAssignment(parsed, caName, key);
      if (a) {
        const tokens = splitList(a.value);
        const bad = tokens.filter((t) => !opts.has(t.toLowerCase()));
        if (bad.length) addCfg(report, 'fail', 'CFG-CA-DISPLAY', `[${caName}] ${key} contains unknown option(s): ${bad.join(', ')}`, 'Use only OpenSSL supported name/cert display flags.', 'OpenSSL ca(1)', loc(a.line));
        else addCfg(report, 'pass', 'CFG-CA-DISPLAY-OK', `[${caName}] ${key} is valid`, `${tokens.length} display option(s).`, 'OpenSSL ca(1)', loc(a.line));
      }
    }
    for (const key of ['x509_extensions', 'crl_extensions']) {
      const a = getAssignment(parsed, caName, key);
      if (a && !parsed.sections.has(a.value)) addCfg(report, 'fail', 'CFG-CA-EXTREF', `[${caName}] ${key} references missing section [${a.value}]`, 'Create the extension section or correct the name.', 'OpenSSL ca(1)', loc(a.line));
    }
    if (getAssignment(parsed, caName, 'crlnumber')) {
      addCfg(report, 'pass', 'CFG-CA-CRLNUM', `[${caName}] crlnumber is configured`, 'OpenSSL ca will emit a v2 CRL with a CRL Number extension (RFC 5280 §5.2.3).', 'RFC 5280 §5.2.3', loc(getAssignment(parsed, caName, 'crlnumber').line));
    } else {
      addCfg(report, 'warn', 'CFG-CA-CRLNUM', `[${caName}] has no crlnumber`, 'If this CA issues CRLs, RFC 5280 §5.2.3 requires a non-critical CRL Number extension; configure crlnumber and a CRL extension profile.', 'RFC 5280 §5.2.3', loc(ca.line));
    }
    const crlExtRef = getAssignment(parsed, caName, 'crl_extensions');
    if (crlExtRef) {
      const crlSec = parsed.sections.get(crlExtRef.value);
      if (crlSec) {
        const aki = crlSec.assignments.find((x) => x.name.toLowerCase() === 'authoritykeyidentifier');
        if (!aki || leadingCritical(aki.rawValue).rest.toLowerCase() === 'none') addCfg(report, 'fail', 'CFG-CA-CRL-AKI', `[${crlSec.name}] lacks authorityKeyIdentifier for CRLs`, 'RFC 5280 §5.2.1 requires AKI using the key identifier method in every CRL. OpenSSL 4.0+ does not add it automatically; add authorityKeyIdentifier = keyid:always.', 'RFC 5280 §5.2.1', locate(crlSec.name, aki ? aki.line : crlSec.line));
        else addCfg(report, 'pass', 'CFG-CA-CRL-AKI-OK', `[${crlSec.name}] includes AKI for CRLs`, 'Generated CRLs can carry the required authorityKeyIdentifier extension.', 'RFC 5280 §5.2.1', locate(crlSec.name, aki.line));
      }
    } else {
      addCfg(report, 'warn', 'CFG-CA-CRL-AKI-MISSING', `[${caName}] has no crl_extensions`, 'OpenSSL 4.1 does not add AKI to CRLs automatically. If this CA issues CRLs, configure crl_extensions pointing to a section with authorityKeyIdentifier = keyid:always (RFC 5280 §5.2.1).', 'RFC 5280 §5.2.1', loc(ca.line));
    }
    addCfg(report, 'pass', 'CFG-CA-OK', `[${caName}] parsed`, `${ca.assignments.length} active CA directive(s).`, 'OpenSSL ca(1)', locate(caName, ca.line));
  }

  // ---------------------------------------------------------------------------
  // Config extension value checks
  // ---------------------------------------------------------------------------

  function makeExtContext(report, parsed, aliases, section, assign, critical, rest) {
    const loc = locate(section.name, assign.line);
    return {
      report, parsed, aliases, section, assign, critical, rest, loc,
      value: unquoteValue(rest),
      fail(code, title, detail, rfc, extra) {
        const where = typeof extra === 'string' && /^\[[^\]]+\] line \d+$/.test(extra) ? extra : loc;
        addCfg(report, 'fail', code, title, detail, rfc, where, where === extra ? '' : extra);
      },
      warn(code, title, detail, rfc, extra) {
        const where = typeof extra === 'string' && /^\[[^\]]+\] line \d+$/.test(extra) ? extra : loc;
        addCfg(report, 'warn', code, title, detail, rfc, where, where === extra ? '' : extra);
      },
      pass(code, title, detail, rfc, where) { addCfg(report, 'pass', code, title, detail, rfc, where || loc); },
      info(code, title, detail, rfc, where) { addCfg(report, 'info', code, title, detail, rfc, where || loc); },
      getSection(name) { return parsed.sections.get(name) || null; },
    };
  }

  function parseGeneralNameConfig(ctx, token, options = {}) {
    const value = ascii(token);
    const colon = value.indexOf(':');
    if (colon <= 0) {
      ctx.fail('CFG-GN-FORMAT', `Malformed GeneralName ${JSON.stringify(value)}`, 'Use type:value where type is DNS, IP, email, URI, RID, dirName or otherName.', 'RFC 5280 §4.2.1.6 / OpenSSL x509v3_config(5)');
      return null;
    }
    const type = value.slice(0, colon).toLowerCase();
    const body = value.slice(colon + 1);
    const map = { dns: 'DNS', ip: 'IP', email: 'email', uri: 'URI', rid: 'RID', dirname: 'dirName', othername: 'otherName', issuer: 'issuer' };
    const displayType = map[type] || type;
    if (type === 'email' && /^copy$/i.test(body)) {
      if (options.allowEmailCopy === false) ctx.fail('CFG-GN-EMAILCOPY', 'email:copy is not supported here', 'issuerAltName does not support email:copy; use explicit email SANs.', 'OpenSSL x509v3_config(5)');
      else ctx.pass('CFG-GN-EMAILCOPY', 'email:copy accepted', 'Copies emailAddress from the subject DN into the SAN.', 'OpenSSL x509v3_config(5)');
      return { type: 'email', value: 'copy', action: 'copy' };
    }
    if (type === 'email' && /^move$/i.test(body)) {
      ctx.fail('CFG-GN-EMAILMOVE', 'email:move is not usable in OpenSSL 4.1.1', 'x509v3_config(5) mentions email:move, but OpenSSL 4.1.1 copy_email(move=1) always fails. Use email:copy or explicit email SANs.', 'OpenSSL 4.1.1 behaviour');
      return null;
    }
    if (type === 'issuer') {
      if (options.allowIssuerCopy) {
        if (!/^copy$/i.test(body)) ctx.fail('CFG-GN-ISSUER', 'issuer:copy is the only issuer action supported', `Got ${JSON.stringify(body)}.`, 'OpenSSL x509v3_config(5)');
        else ctx.pass('CFG-GN-ISSUERCOPY', 'issuer:copy accepted', 'Copies SANs from the issuer certificate (final CA-issued certificate only).', 'RFC 5280 §4.2.1.7');
        return { type: 'issuer', value: body, action: 'copy' };
      }
      ctx.fail('CFG-GN-ISSUER', 'issuer:copy is only valid in issuerAltName', 'Use DNS:, URI:, email:, IP:, RID:, dirName: or otherName: here.', 'OpenSSL x509v3_config(5)');
      return null;
    }
    switch (type) {
      case 'dns': {
        if (!core.validDnsName(body, true)) {
          ctx.fail('CFG-GN-DNS', `Invalid DNS name ${JSON.stringify(body)}`, 'Use a hostname without scheme/port (labels 1..63, total <=253); a left-most wildcard *.example.com is a TLS convention.', 'RFC 5280 §4.2.1.6, RFC 9525');
          return null;
        }
        if (body.startsWith('*.')) ctx.info('CFG-GN-WILDCARD', `Wildcard DNS name ${body}`, 'A wildcard is a TLS/application convention (RFC 9525), not RFC 5280 dNSName syntax; prefer explicit names if possible.', 'RFC 9525');
        else ctx.pass('CFG-GN-DNS', `DNS name ${body} accepted`, 'dNSName IA5String syntax valid.', 'RFC 5280 §4.2.1.6');
        return { type: 'dNSName', value: body };
      }
      case 'ip': {
        const ip = core.validIp(body);
        if (!ip) { ctx.fail('CFG-GN-IP', `Invalid IP address ${JSON.stringify(body)}`, 'Use a valid IPv4 (4 octets) or IPv6 (16 octets) address.', 'RFC 5280 §4.2.1.6'); return null; }
        ctx.pass('CFG-GN-IP', `IP address ${body} accepted`, `iPAddress is ${ip.family === 4 ? 4 : 16} bytes.`, 'RFC 5280 §4.2.1.6');
        return { type: 'iPAddress', value: body };
      }
      case 'email': {
        if (!core.validMailbox(body)) { ctx.fail('CFG-GN-EMAIL', `Invalid email SAN ${JSON.stringify(body)}`, 'rfc822Name is a bare Mailbox local@domain (no phrase, comments or angle brackets).', 'RFC 5280 §4.2.1.6'); return null; }
        ctx.pass('CFG-GN-EMAIL', `Email SAN ${body} accepted`, 'rfc822Name syntax valid.', 'RFC 5280 §4.2.1.6');
        return { type: 'rfc822Name', value: body };
      }
      case 'uri': {
        if (!core.validUri(body)) { ctx.fail('CFG-GN-URI', `Invalid URI ${JSON.stringify(body)}`, 'Use an absolute URI with scheme (https://, ldap://, spiffe://, ...), no spaces.', 'RFC 5280 §4.2.1.6 / RFC 3986'); return null; }
        ctx.pass('CFG-GN-URI', `URI ${body} accepted`, 'uniformResourceIdentifier absolute URI syntax valid.', 'RFC 5280 §4.2.1.6');
        return { type: 'uniformResourceIdentifier', value: body };
      }
      case 'rid': {
        const resolved = resolveOidToken(body, ctx.aliases);
        if (!resolved) { ctx.fail('CFG-GN-RID', `Invalid registered ID ${JSON.stringify(body)}`, 'RID must be a numeric OID or an alias from [oid_section].', 'RFC 5280 §4.2.1.6'); return null; }
        ctx.pass('CFG-GN-RID', `Registered ID ${resolved} accepted`, 'registeredID OID syntax valid.', 'RFC 5280 §4.2.1.6');
        return { type: 'registeredID', value: resolved };
      }
      case 'dirname': {
        const target = body.trim();
        const sec = ctx.getSection(target);
        if (!sec) { ctx.fail('CFG-GN-DIRNAME', `dirName section [${target}] is missing`, 'The value is a config section name containing a DN (C/O/CN...), not text.', 'OpenSSL x509v3_config(5)'); return null; }
        if (sec.assignments.length === 0) { ctx.fail('CFG-GN-DIRNAME-EMPTY', `dirName section [${target}] is empty`, 'Populate the section with DN fields.', 'OpenSSL x509v3_config(5)'); return null; }
        ctx.pass('CFG-GN-DIRNAME', `dirName section [${target}] found`, `${sec.assignments.length} DN field(s).`, 'RFC 5280 §4.2.1.6');
        return { type: 'directoryName', value: target };
      }
      case 'othername': {
        const semi = body.indexOf(';');
        if (semi < 0) {
          ctx.fail('CFG-GN-OTHERN-SYNTAX', 'otherName needs a semicolon between OID and FORMAT:value', `Use otherName:OID;FORMAT:VALUE (e.g. otherName:1.3.6.1.4.1.32473.8.1;UTF8:Example). Got ${JSON.stringify(body)}.`, 'OpenSSL x509v3_config(5) / ASN1_generate_nconf(3)');
          return null;
        }
        const oidPart = body.slice(0, semi).trim();
        const expr = body.slice(semi + 1).trim();
        const oid = resolveOidToken(oidPart, ctx.aliases);
        if (!oid) ctx.fail('CFG-GN-OTHERN-OID', `otherName OID ${JSON.stringify(oidPart)} is invalid`, 'Use a numeric OID or an alias registered under the early [oid_section].', 'OpenSSL x509v3_config(5)');
        const exprColon = expr.indexOf(':');
        if (exprColon <= 0) ctx.fail('CFG-GN-OTHERN-VALUE', `otherName value ${JSON.stringify(expr)} lacks FORMAT:VALUE`, 'After the semicolon, give ASN1 type and value separated by colon, e.g. UTF8:Example.', 'ASN1_generate_nconf(3)');
        else {
          const asnType = expr.slice(0, exprColon).trim();
          const asnValue = expr.slice(exprColon + 1);
          if (!/^(UTF8|IA5|PRINTABLE|T61|BMP|UNIVERSAL|OCTET|INTEGER|BOOLEAN|OID|SEQUENCE|SET|DER)/i.test(asnType)) ctx.warn('CFG-GN-OTHERN-TYPE', `otherName ASN.1 format ${JSON.stringify(asnType)} may be unsupported`, 'Common formats: UTF8, IA5, PRINTABLE, BMP, OCTET, INTEGER, OID, SEQUENCE:<section>.', 'ASN1_generate_nconf(3)');
          if (asnValue.length === 0) ctx.fail('CFG-GN-OTHERN-EMPTY', 'otherName value is empty', 'Provide text after FORMAT:.', 'ASN1_generate_nconf(3)');
        }
        if (oid && exprColon > 0) ctx.pass('CFG-GN-OTHERN', `otherName ${oid} accepted`, `OID + ";" + ${expr.slice(0, exprColon)} + ":" + value syntax parsed.`, 'RFC 5280 §4.2.1.6 / ASN1_generate_nconf(3)');
        return { type: 'otherName', value: body };
      }
      default:
        ctx.fail('CFG-GN-TYPE', `Unsupported GeneralName type ${JSON.stringify(displayType)}`, 'Supported: DNS, IP, email, URI, RID, dirName, otherName (plus email:copy / issuer:copy where allowed).', 'OpenSSL x509v3_config(5)');
        return null;
    }
  }

  function validateGeneralNamesValue(ctx, value, label, options = {}) {
    const names = [];
    const trimmed = ascii(value);
    if (trimmed.startsWith('@')) {
      const secName = trimmed.slice(1).trim();
      const sec = ctx.getSection(secName);
      if (!sec) { ctx.fail('CFG-SAN-SECTION', `${label} references missing section [${secName}]`, 'Create the long-form section or correct the name.', 'OpenSSL x509v3_config(5)'); return names; }
      if (sec.assignments.length === 0) { ctx.fail('CFG-SAN-EMPTY', `${label} section [${secName}] is empty`, 'Add numbered entries such as DNS.1 = www.example.com.', 'OpenSSL x509v3_config(5)'); return names; }
      const seenUnnumbered = new Set();
      for (const a of sec.assignments) {
        const m = /^([A-Za-z]+)(?:\.(\d+))?$/.exec(a.name);
        if (!m) { ctx.fail('CFG-SAN-KEY', `[${secName}] has invalid entry key "${a.name}"`, 'Use DNS.1, IP.1, email.1, URI.1, RID.1, dirName.1, otherName.1, ...', 'OpenSSL x509v3_config(5)', locate(secName, a.line)); continue; }
        const base = m[1].toLowerCase();
        if (!m[2] && seenUnnumbered.has(base)) ctx.warn('CFG-SAN-UNNUMBERED', `[${secName}] repeats unnumbered ${base}`, 'Unnumbered duplicates overwrite each other; number entries .1, .2, ...', 'OpenSSL config(5)', locate(secName, a.line));
        seenUnnumbered.add(base);
        const allowedBases = { dns: 'DNS', ip: 'IP', email: 'email', uri: 'URI', rid: 'RID', dirname: 'dirName', othername: 'otherName' };
        const canonical = allowedBases[base] || (options.allowIssuerCopy && base === 'issuer' ? 'issuer' : null);
        if (!canonical) { ctx.fail('CFG-SAN-KEY', `[${secName}] has unsupported entry type "${m[1]}"`, 'Use DNS, IP, email, URI, RID, dirName or otherName' + (options.allowIssuerCopy ? ', or issuer' : '') + '.', 'OpenSSL x509v3_config(5)', locate(secName, a.line)); continue; }
        if (canonical === 'otherName' && !a.value.includes(';')) {
          ctx.fail('CFG-GN-OTHERN-SYNTAX', `[${secName}] ${a.name}: otherName needs OID;FORMAT:value`, `Got ${JSON.stringify(a.value)}; use e.g. 1.3.6.1.4.1.32473.8.1;UTF8:Example (no "otherName:" prefix in a long-form entry).`, 'OpenSSL x509v3_config(5)', locate(secName, a.line));
          continue;
        }
        const token = `${canonical}:${a.value}`;
        const entry = parseGeneralNameConfig(ctx, token, options);
        if (entry) names.push({ ...entry, source: `${secName}.${a.name}` });
      }
      return names;
    }
    const tokens = splitList(trimmed);
    if (tokens.length === 0) { ctx.fail('CFG-GN-EMPTY', `${label} has no values`, 'Provide at least one GeneralName.', 'RFC 5280 §4.2.1.6'); return names; }
    for (const token of tokens) {
      const entry = parseGeneralNameConfig(ctx, token, options);
      if (entry) names.push(entry);
    }
    return names;
  }

  function validateAccessInfoValue(ctx, value, label, isAia) {
    const entries = splitList(ascii(value));
    if (entries.length === 0) { ctx.fail('CFG-AIA-EMPTY', `${label} has no AccessDescription entries`, 'Use method;location[, method;location...] such as OCSP;URI:http://ocsp.example.com/.', 'RFC 5280 §4.2.2.1'); return; }
    for (const entry of entries) {
      const parts = splitFirst(entry, ';');
      if (!parts) { ctx.fail('CFG-AIA-FORMAT', `${label} entry ${JSON.stringify(entry)} needs method;location`, 'Example: OCSP;URI:http://ocsp.example.com/ or caIssuers;URI:http://ca.example.com/ca.crt', 'RFC 5280 §4.2.2.1'); continue; }
      const [methodRaw, locationRaw] = parts;
      const methodLower = methodRaw.toLowerCase();
      const methodOid = ACCESS_METHODS[methodLower] || resolveOidToken(methodRaw, ctx.aliases);
      if (!methodOid) { ctx.fail('CFG-AIA-METHOD', `${label} has unknown access method ${JSON.stringify(methodRaw)}`, 'Known names: OCSP, caIssuers, caRepository, ad_timestamping, AD_DVCS; or a numeric OID.', 'RFC 5280 §4.2.2.1'); continue; }
      const loc = parseGeneralNameConfig(ctx, locationRaw, { allowEmailCopy: false });
      if (loc && isAia && (methodLower === 'ocsp' || methodLower === 'caissuers') && loc.type !== 'uniformResourceIdentifier') ctx.warn('CFG-AIA-URI', `${label} ${methodRaw} location is not a URI`, 'RFC 5280 recommends URI (HTTP/LDAP) for OCSP and caIssuers accessLocation.', 'RFC 5280 §4.2.2.1');
    }
    ctx.pass('CFG-AIA-VAL', `${label} entries parsed`, `${entries.length} access description(s).`, 'RFC 5280 §4.2.2');
  }

  function validateCrlDpValue(ctx, value, label) {
    const rest = ascii(value);
    if (rest.startsWith('@')) {
      ctx.fail('CFG-CRLDP-AT', `${label} section reference must NOT use "@"`, `Use ${label} = section_name (not @section_name).`, 'OpenSSL x509v3_config(5)');
      return;
    }
    const tokens = splitList(rest);
    if (tokens.length === 0) { ctx.fail('CFG-CRLDP-EMPTY', `${label} has no value`, 'Provide a URI or a section name.', 'RFC 5280 §4.2.1.13'); return; }
    const first = tokens[0];
    const isSectionRef = tokens.length === 1 && !first.includes(':') && /^[A-Za-z_][A-Za-z0-9_]*$/.test(first);
    if (isSectionRef) {
      const sec = ctx.getSection(first);
      if (!sec) { ctx.fail('CFG-CRLDP-SECTION', `${label} section [${first}] is missing`, 'Create the long-form DistributionPoint section or correct the name.', 'OpenSSL x509v3_config(5)'); return; }
      const seen = new Set();
      for (const a of sec.assignments) {
        const k = a.name.toLowerCase();
        const val = a.value;
        if (k === 'fullname') {
          if (seen.has('fullname')) ctx.fail('CFG-CRLDP-DUP', `[${first}] has multiple fullname fields`, 'Only one DistributionPointName is allowed.', 'RFC 5280 §4.2.1.13', locate(first, a.line));
          seen.add('fullname');
          if (val.startsWith('@')) {
            const target = ctx.getSection(val.slice(1).trim());
            if (!target) ctx.fail('CFG-CRLDP-FULLNAME', `[${first}] fullname references missing section [${val.slice(1).trim()}]`, 'Create the section containing GeneralNames.', 'OpenSSL x509v3_config(5)', locate(first, a.line));
          } else validateGeneralNamesValue(ctx, val, `${label}.fullname`);
        } else if (k === 'relativename') {
          if (seen.has('relativename')) ctx.fail('CFG-CRLDP-DUP', `[${first}] has multiple relativename fields`, 'Only one DistributionPointName is allowed.', 'RFC 5280 §4.2.1.13', locate(first, a.line));
          seen.add('relativename');
          const target = ctx.getSection(val);
          if (!target) ctx.fail('CFG-CRLDP-REL', `[${first}] relativename references missing section [${val}]`, 'relativename value is the name of a section containing the DN fragment.', 'OpenSSL x509v3_config(5)', locate(first, a.line));
          else ctx.warn('CFG-CRLDP-REL-WARN', `${label} uses relativename`, 'RFC 5280 §4.2.1.13: conforming CAs SHOULD NOT use nameRelativeToCRLIssuer.', 'RFC 5280 §4.2.1.13', locate(first, a.line));
        } else if (k === 'reasons') {
          for (const r of splitList(val)) if (!REASON_NAMES.has(r.toLowerCase())) ctx.fail('CFG-CRLDP-REASON', `[${first}] unknown reason ${JSON.stringify(r)}`, 'Use keyCompromise, CACompromise, affiliationChanged, superseded, cessationOfOperation, certificateHold, privilegeWithdrawn, AACompromise.', 'RFC 5280 §4.2.1.13', locate(first, a.line));
        } else if (k === 'crlissuer') {
          validateGeneralNamesValue(ctx, val, `${label}.CRLissuer`, { allowEmailCopy: false });
        } else {
          ctx.fail('CFG-CRLDP-FIELD', `[${first}] unknown DistributionPoint field "${a.name}"`, 'Allowed: fullname, relativename, reasons, CRLissuer.', 'OpenSSL x509v3_config(5)', locate(first, a.line));
        }
      }
      if (!seen.has('fullname') && !seen.has('relativename') && !sec.assignments.some((a) => a.name.toLowerCase() === 'crlissuer')) ctx.fail('CFG-CRLDP-REASONONLY', `[${first}] DistributionPoint has no distributionPoint or cRLIssuer`, 'A DistributionPoint MUST NOT contain only reasons.', 'RFC 5280 §4.2.1.13', locate(first, sec.line));
      if (seen.has('fullname') && seen.has('relativename')) ctx.fail('CFG-CRLDP-BOTH', `[${first}] has both fullname and relativename`, 'A DistributionPointName is a CHOICE of one; remove one.', 'RFC 5280 §4.2.1.13', locate(first, sec.line));
      ctx.pass('CFG-CRLDP-SECTION-OK', `${label} section [${first}] parsed`, `${sec.assignments.length} field(s).`, 'RFC 5280 §4.2.1.13');
      return;
    }
    for (const token of tokens) {
      const gn = parseGeneralNameConfig(ctx, token, { allowEmailCopy: false });
      if (gn && gn.type !== 'uniformResourceIdentifier') ctx.warn('CFG-CRLDP-URI', `${label} entry is not a URI`, `Got ${token}; DistributionPointName SHOULD include at least one LDAP or HTTP URI.`, 'RFC 5280 §4.2.1.13');
    }
    ctx.pass('CFG-CRLDP-VAL', `${label} entries parsed`, `${tokens.length} URIs/names.`, 'RFC 5280 §4.2.1.13');
  }

  function validatePoliciesValue(ctx, value) {
    const tokens = splitList(ascii(value));
    if (tokens.length === 0) { ctx.fail('CFG-CP-EMPTY', 'certificatePolicies has no policies', 'Provide at least one policy OID or @policy_section.', 'RFC 5280 §4.2.1.4'); return; }
    const seen = new Set();
    for (const token of tokens) {
      if (token.toLowerCase() === 'ia5org') { ctx.info('CFG-CP-IA5ORG', 'ia5org flag present', 'Forces userNotice organization to IA5String instead of DisplayText.', 'RFC 5280 §4.2.1.4'); continue; }
      if (token.startsWith('@')) {
        const psecName = token.slice(1).trim();
        const psec = ctx.getSection(psecName);
        if (!psec) { ctx.fail('CFG-CP-SECTION', `certificatePolicies references missing section [${psecName}]`, 'Create the policy section.', 'OpenSSL x509v3_config(5)'); continue; }
        let policyId = null;
        for (const a of psec.assignments) {
          const k = a.name;
          const lk = k.toLowerCase();
          if (lk === 'policyidentifier') {
            const resolved = resolveOidToken(a.value, ctx.aliases);
            if (!resolved) ctx.fail('CFG-CP-OID', `[${psecName}] policyIdentifier ${JSON.stringify(a.value)} is not a valid OID/alias`, 'Use a numeric OID or an alias registered under the early default-section [oid_section].', 'RFC 5280 §4.2.1.4', locate(psecName, a.line));
            else policyId = resolved;
          } else if (/^cps\.\d+$/.test(lk)) {
            if (!core.validUri(a.value)) ctx.fail('CFG-CP-CPS', `[${psecName}] ${k} must be an absolute URI`, `Got ${JSON.stringify(a.value)}.`, 'RFC 5280 §4.2.1.4', locate(psecName, a.line));
            else ctx.pass('CFG-CP-CPS-OK', `[${psecName}] ${k} URI accepted`, a.value, 'RFC 5280 §4.2.1.4', locate(psecName, a.line));
          } else if (/^usernotice\.\d+$/.test(lk)) {
            if (!a.value.startsWith('@')) { ctx.fail('CFG-CP-NOTICE', `[${psecName}] ${k} must reference @notice_section`, `Got ${JSON.stringify(a.value)}.`, 'OpenSSL x509v3_config(5)', locate(psecName, a.line)); continue; }
            const nsec = ctx.getSection(a.value.slice(1).trim());
            if (!nsec) { ctx.fail('CFG-CP-NOTICE', `[${psecName}] ${k} references missing notice section [${a.value.slice(1).trim()}]`, 'Create the notice section.', 'OpenSSL x509v3_config(5)', locate(psecName, a.line)); continue; }
            let hasOrg = false, hasNums = false, hasExplicit = false;
            for (const n of nsec.assignments) {
              const nk = n.name.toLowerCase();
              if (nk === 'explicittext') {
                hasExplicit = true;
                let text = n.value;
                let enc = 'default';
                const pm = /^(UTF8|BMP|VISIBLE|IA5):([\s\S]*)$/i.exec(text);
                if (pm) { enc = pm[1].toUpperCase(); text = pm[2]; }
                if (enc === 'IA5') ctx.fail('RFC6818-EXPLICIT-IA5', `[${nsec.name}] explicitText uses IA5String`, 'RFC 6818 §3: conforming CAs MUST NOT encode explicitText as IA5String; use UTF8:.', 'RFC 6818 §3', locate(nsec.name, n.line));
                else if (enc === 'VISIBLE' || enc === 'BMP') ctx.warn('RFC6818-EXPLICIT-ENC', `[${nsec.name}] explicitText uses ${enc}String`, 'RFC 6818 §3: SHOULD use UTF8String; Visible/BMP less preferred.', 'RFC 6818 §3', locate(nsec.name, n.line));
                else if (enc === 'UTF8') ctx.pass('RFC6818-EXPLICIT-UTF8', `[${nsec.name}] explicitText uses UTF8String`, 'Preferred encoding.', 'RFC 6818 §3', locate(nsec.name, n.line));
                else ctx.info('CFG-CP-EXPLICIT-ENC', `[${nsec.name}] explicitText has no UTF8: prefix`, 'OpenSSL chooses an encoding; RFC 6818 prefers UTF8String. Add UTF8: explicitly.', 'RFC 6818 §3', locate(nsec.name, n.line));
                if (text.length < 1 || text.length > 200) ctx.fail('RFC5280-CP-EXPLICIT-LEN', `[${nsec.name}] explicitText length out of range`, `Got ${text.length} characters; RFC 5280 sets maximum 200 characters.`, 'RFC 5280 §4.2.1.4, RFC 6818 §3', locate(nsec.name, n.line));
                if (/[\u0000-\u001f\u007f-\u009f]/.test(text)) ctx.warn('RFC6818-EXPLICIT-CTRL', `[${nsec.name}] explicitText has control characters`, 'RFC 6818 §3: SHOULD NOT include control characters.', 'RFC 6818 §3', locate(nsec.name, n.line));
                if ((enc === 'UTF8' || enc === 'BMP') && text.normalize('NFC') !== text) ctx.warn('RFC6818-EXPLICIT-NFC', `[${nsec.name}] explicitText is not NFC-normalized`, 'When UTF8String/BMPString is used, character sequences SHOULD be Unicode NFC.', 'RFC 6818 §3', locate(nsec.name, n.line));
              } else if (nk === 'organization') { hasOrg = true; }
              else if (nk === 'noticenumbers') {
                hasNums = true;
                for (const num of splitList(n.value)) if (parseIntStrict(num) === null) ctx.fail('CFG-CP-NOTICENUM', `[${nsec.name}] noticeNumbers entry ${JSON.stringify(num)} is not an integer`, 'Use comma-separated integers, e.g. 1, 2.', 'RFC 5280 §4.2.1.4', locate(nsec.name, n.line));
              } else ctx.fail('CFG-CP-NOTICEFIELD', `[${nsec.name}] unknown userNotice field "${n.name}"`, 'Allowed: explicitText, organization, noticeNumbers.', 'OpenSSL x509v3_config(5)', locate(nsec.name, n.line));
            }
            if (hasOrg !== hasNums) ctx.fail('CFG-CP-NOTICEPAIR', `[${nsec.name}] organization and noticeNumbers must appear together`, 'RFC 5280 §4.2.1.4 requires both or neither in NoticeReference.', 'RFC 5280 §4.2.1.4', locate(nsec.name, nsec.line));
            if (!hasExplicit && !hasOrg && !hasNums) ctx.warn('CFG-CP-NOTICE-EMPTY', `[${nsec.name}] notice section is empty`, 'Add explicitText (and/or organization+noticeNumbers).', 'OpenSSL x509v3_config(5)', locate(nsec.name, nsec.line));
          } else ctx.fail('CFG-CP-FIELD', `[${psecName}] unknown policy field "${k}"`, 'Allowed: policyIdentifier, CPS.n, userNotice.n.', 'OpenSSL x509v3_config(5)', locate(psecName, a.line));
        }
        if (!policyId) ctx.fail('CFG-CP-NOID', `[${psecName}] policyIdentifier is missing`, 'A policy section must include a numeric policyIdentifier (or alias registered early).', 'RFC 5280 §4.2.1.4', locate(psecName, psec.line));
        else {
          if (seen.has(policyId)) ctx.fail('RFC5280-4.2.1.4-DUP', `Duplicate certificate policy OID ${policyId}`, 'A certificate policy OID MUST NOT appear more than once.', 'RFC 5280 §4.2.1.4', locate(psecName, psec.line));
          seen.add(policyId);
          ctx.pass('CFG-CP-SECTION-OK', `certificatePolicies section [${psecName}] parsed`, `policyIdentifier=${policyId}`, 'RFC 5280 §4.2.1.4', locate(psecName, psec.line));
        }
      } else {
        const oid = resolveOidToken(token, ctx.aliases);
        if (!oid) { ctx.fail('CFG-CP-OID', `Invalid policy OID/alias ${JSON.stringify(token)}`, 'Use numeric OID(s) or @policy_section.', 'RFC 5280 §4.2.1.4'); continue; }
        if (seen.has(oid)) ctx.fail('RFC5280-4.2.1.4-DUP', `Duplicate certificate policy OID ${oid}`, 'A certificate policy OID MUST NOT appear more than once.', 'RFC 5280 §4.2.1.4');
        seen.add(oid);
        ctx.pass('CFG-CP-OID-OK', `Policy OID ${oid} accepted`, 'Numeric policy identifier.', 'RFC 5280 §4.2.1.4');
      }
    }
  }

  function validateNameConstraintsValue(ctx, value) {
    const tokens = splitList(ascii(value));
    if (tokens.length === 0) { ctx.fail('CFG-NC-EMPTY', 'nameConstraints has no subtrees', 'Provide at least one permitted;TYPE:value or excluded;TYPE:value entry.', 'RFC 5280 §4.2.1.10'); return; }
    for (const token of tokens) {
      const parts = splitFirst(token, ';');
      if (!parts) { ctx.fail('CFG-NC-FORMAT', `nameConstraints entry ${JSON.stringify(token)} needs permitted;TYPE:value or excluded;TYPE:value`, 'Example: permitted;DNS:example.com, excluded;DNS:internal.example.com', 'RFC 5280 §4.2.1.10'); continue; }
      const kind = parts[0].toLowerCase();
      if (kind !== 'permitted' && kind !== 'excluded') { ctx.fail('CFG-NC-KIND', `nameConstraints kind ${JSON.stringify(parts[0])} must be permitted or excluded`, '', 'RFC 5280 §4.2.1.10'); continue; }
      const tv = splitFirst(parts[1], ':');
      if (!tv) { ctx.fail('CFG-NC-TYPE', `nameConstraints entry ${JSON.stringify(token)} lacks TYPE:value`, 'Types: DNS, email, URI, IP, dirName, RID.', 'RFC 5280 §4.2.1.10'); continue; }
      const type = tv[0].toLowerCase();
      const body = tv[1];
      if (type === 'dns') {
        if (body.startsWith('.') && core.validDnsName(body.slice(1), false)) {
          ctx.warn('CFG-NC-DNS-DOT', `DNS constraint ${body} uses a leading dot`, `OpenSSL accepts this shorthand, but RFC 5280 expresses DNS constraints as ${body.slice(1)} (that domain and names formed by adding labels to its left).`, 'RFC 5280 §4.2.1.10', `Use DNS:${body.slice(1)} instead of DNS:${body}.`);
        } else if (!core.validDnsName(body, false)) {
          ctx.fail('CFG-NC-DNS', `Invalid DNS name constraint ${JSON.stringify(body)}`, 'Use a host or domain such as example.com or internal.example.com (no leading dot).', 'RFC 5280 §4.2.1.10');
        } else ctx.pass('CFG-NC-DNS-OK', `DNS constraint ${body} accepted`, 'DNS name constraint syntax valid; covers this domain and subdomains.', 'RFC 5280 §4.2.1.10');
      } else if (type === 'email') {
        const ok = body.startsWith('.') ? core.validDnsName(body.slice(1), false) : (core.validMailbox(body) || core.validDnsName(body, false));
        if (!ok) ctx.fail('CFG-NC-EMAIL', `Invalid email name constraint ${JSON.stringify(body)}`, 'Use mailbox, host, or .domain (leading dot = all mailboxes in domain).', 'RFC 5280 §4.2.1.10');
        else ctx.pass('CFG-NC-EMAIL-OK', `email constraint ${body} accepted`, 'rfc822Name constraint syntax valid.', 'RFC 5280 §4.2.1.10');
      } else if (type === 'uri') {
        const check = body.startsWith('.') ? core.validDnsName(body.slice(1), false) : core.validDnsName(body, false);
        if (!check) ctx.fail('CFG-NC-URI', `Invalid URI name constraint ${JSON.stringify(body)}`, 'Use a fully qualified hostname or leading-dot domain (host part only, no scheme).', 'RFC 5280 §4.2.1.10');
        else ctx.pass('CFG-NC-URI-OK', `URI constraint ${body} accepted`, 'URI host constraint syntax valid.', 'RFC 5280 §4.2.1.10');
      } else if (type === 'ip') {
        const slash = splitFirst(body, '/');
        if (!slash) { ctx.fail('CFG-NC-IP', `IP constraint ${JSON.stringify(body)} needs address/mask`, 'Example: 192.0.2.0/255.255.255.0 (not /24). RFC 5280 encodes 8 octets IPv4 or 32 octets IPv6.', 'RFC 5280 §4.2.1.10'); continue; }
        const a = core.validIp(slash[0]);
        const m = core.validIp(slash[1]);
        if (!a || !m || a.family !== m.family) ctx.fail('CFG-NC-IP', `Invalid IP constraint ${JSON.stringify(body)}`, 'Use a valid IPv4 address and dotted mask pair, or IPv6 address and mask pair.', 'RFC 5280 §4.2.1.10');
        else ctx.pass('CFG-NC-IP-OK', `IP constraint ${body} accepted`, 'IPv4/IPv6 address/mask pair syntax valid (8 or 32 octets).', 'RFC 5280 §4.2.1.10');
      } else if (type === 'dirname') {
        const sec = ctx.getSection(body);
        if (!sec || sec.assignments.length === 0) ctx.fail('CFG-NC-DIRNAME', `dirname constraint section [${body}] is missing or empty`, 'The value is a section containing a DN.', 'RFC 5280 §4.2.1.10');
        else ctx.pass('CFG-NC-DIRNAME-OK', `dirName constraint section [${body}] found`, `${sec.assignments.length} field(s).`, 'RFC 5280 §4.2.1.10');
      } else if (['rid', 'registeredid', 'x400address', 'edipartyname', 'othername'].includes(type)) {
        if (type === 'rid' || type === 'registeredid') {
          if (!resolveOidToken(body, ctx.aliases)) ctx.fail('CFG-NC-RID', `Invalid registeredID name constraint ${JSON.stringify(body)}`, 'Use an OID or alias.', 'RFC 5280 §4.2.1.10');
          else ctx.warn('CFG-NC-FORM', 'registeredID name constraint is discouraged', 'RFC 5280 says CAs SHOULD NOT impose name constraints on registeredID, x400Address or ediPartyName; otherName semantics are undefined.', 'RFC 5280 §4.2.1.10');
        } else ctx.warn('CFG-NC-FORM', `${type} name constraint is discouraged`, 'RFC 5280 says CAs SHOULD NOT impose name constraints on x400Address, ediPartyName, registeredID; otherName semantics are undefined.', 'RFC 5280 §4.2.1.10');
      } else {
        ctx.fail('CFG-NC-TYPE', `Unknown nameConstraints type ${JSON.stringify(tv[0])}`, 'Supported: DNS, email, URI, IP, dirName, RID (discouraged forms also warned).', 'RFC 5280 §4.2.1.10');
      }
    }
  }

  function validateProxyCertInfoValue(ctx, value) {
    let fields = [];
    const v = ascii(value);
    if (v.startsWith('@')) {
      const sec = ctx.getSection(v.slice(1).trim());
      if (!sec) { ctx.fail('CFG-PROXY-SECTION', `proxyCertInfo references missing section [${v.slice(1).trim()}]`, '', 'OpenSSL x509v3_config(5)'); return; }
      fields = sec.assignments.map((a) => ({ key: a.name, value: a.value, line: a.line }));
    } else {
      for (const token of splitList(v)) {
        const parts = splitFirst(token, ':');
        if (!parts) { ctx.fail('CFG-PROXY-FORMAT', `proxyCertInfo entry ${JSON.stringify(token)} needs key:value`, 'Keys: language, pathlen, policy.', 'OpenSSL x509v3_config(5)'); continue; }
        fields.push({ key: parts[0], value: parts[1], line: ctx.assign.line });
      }
    }
    let language = null, pathlen = null, policy = null;
    for (const f of fields) {
      const k = f.key.toLowerCase();
      if (k === 'language') {
        if (/^id-ppl-inheritall$/i.test(f.value)) language = '1.3.6.1.5.5.7.21.1';
        else if (/^id-ppl-independent$/i.test(f.value)) language = '1.3.6.1.5.5.7.21.2';
        else language = resolveOidToken(f.value, ctx.aliases);
        if (!language) ctx.fail('CFG-PROXY-LANG', `proxyCertInfo language ${JSON.stringify(f.value)} is not an OID or known language`, 'Use id-ppl-inheritAll, id-ppl-independent, or a policy-language OID.', 'RFC 3820 §3.8');
      } else if (k === 'pathlen') {
        const n = parseIntStrict(f.value);
        if (n === null || n < 0) ctx.fail('CFG-PROXY-PATHLEN', `proxyCertInfo pathlen must be a non-negative integer`, `Got ${JSON.stringify(f.value)}.`, 'RFC 3820 §3.8.1');
        else pathlen = n;
      } else if (k === 'policy') {
        if (!/^(text|hex|file):/i.test(f.value)) ctx.fail('CFG-PROXY-POLICY', `proxyCertInfo policy must start with text:, hex: or file:`, `Got ${JSON.stringify(f.value)}.`, 'OpenSSL x509v3_config(5)');
        else if (/^hex:/i.test(f.value) && !isHexBytes(f.value.slice(4))) ctx.fail('CFG-PROXY-POLICY-HEX', 'proxyCertInfo policy hex: value is not valid hex', f.value, 'OpenSSL x509v3_config(5)');
        else policy = f.value;
      } else ctx.fail('CFG-PROXY-FIELD', `Unknown proxyCertInfo field ${JSON.stringify(f.key)}`, 'Allowed: language, pathlen, policy.', 'OpenSSL x509v3_config(5)');
    }
    if (!language) ctx.fail('CFG-PROXY-LANG-MISSING', 'proxyCertInfo language is mandatory', 'Specify language:id-ppl-inheritAll or a policy-language OID.', 'RFC 3820 §3.8');
    if (language && ['1.3.6.1.5.5.7.21.1', '1.3.6.1.5.5.7.21.2'].includes(language) && policy) ctx.fail('RFC3820-POLICY', 'proxyCertInfo policy present with standard language', 'RFC 3820 §3.8: for id-ppl-inheritAll and id-ppl-independent, policy MUST NOT be present.', 'RFC 3820 §3.8');
    if (language) ctx.pass('CFG-PROXY-OK', 'proxyCertInfo fields parsed', `language=${core.oidName(language)}${pathlen !== null ? `, pathlen=${pathlen}` : ''}${policy ? ', policy present' : ''}`, 'RFC 3820 §3.8');
  }

  function validateArbitraryExtension(ctx, key, value) {
    const v = ascii(value);
    if (v.startsWith('@')) { ctx.fail('CFG-EXT-ARBITRARY', `Arbitrary extension ${key} does not accept a bare @section`, 'Use ASN1:SEQUENCE:section_name or DER:hex.', 'OpenSSL x509v3_config(5)'); return; }
    if (v.startsWith('DER:')) {
      if (!isHexBytes(v.slice(4))) ctx.fail('CFG-EXT-DER', `Arbitrary extension ${key} has invalid DER hex`, `Got ${JSON.stringify(v.slice(4))}; use colon-separated or contiguous even-length hex.`, 'ITU-T X.690 DER / OpenSSL x509v3_config(5)');
      else ctx.pass('CFG-EXT-DER-OK', `Arbitrary extension ${key} DER bytes parsed`, `${v.slice(4).replace(/:/g, '').length / 2} raw byte(s).`, 'ITU-T X.690 DER');
      return;
    }
    if (v.startsWith('ASN1:')) {
      const expr = v.slice(5).trim();
      const colon = expr.indexOf(':');
      if (colon <= 0) { ctx.fail('CFG-EXT-ASN1', `Arbitrary extension ${key} ASN1 grammar lacks TYPE:value`, 'Example: ASN1:UTF8String:Example private extension or ASN1:SEQUENCE:section_name.', 'ASN1_generate_nconf(3)'); return; }
      const type = expr.slice(0, colon).trim();
      const val = expr.slice(colon + 1).trim();
      if (/^SEQUENCE$/i.test(type)) {
        if (!ctx.getSection(val)) ctx.fail('CFG-EXT-ASN1-SEQ', `Arbitrary extension ${key} references missing ASN1 SEQUENCE section [${val}]`, 'Create the section containing sequence fields.', 'ASN1_generate_nconf(3)');
        else ctx.pass('CFG-EXT-ASN1-SEQ-OK', `Arbitrary extension ${key} SEQUENCE section [${val}] found`, `${ctx.getSection(val).assignments.length} field(s).`, 'ASN1_generate_nconf(3)');
      } else if (!/^(UTF8|IA5|PRINTABLE|T61|BMP|UNIVERSAL|OCTET|INTEGER|BOOLEAN|OID|BIT|NULL|SET)/i.test(type)) {
        ctx.fail('CFG-EXT-ASN1-TYPE', `Arbitrary extension ${key} has unsupported ASN1 type ${JSON.stringify(type)}`, 'Use UTF8, IA5, PRINTABLE, BMP, OCTET, INTEGER, BOOLEAN, OID, SEQUENCE:<section>, etc.', 'ASN1_generate_nconf(3)');
      } else if (val.length === 0) ctx.fail('CFG-EXT-ASN1-EMPTY', `Arbitrary extension ${key} has empty ASN1 value`, 'Provide a value after TYPE:.', 'ASN1_generate_nconf(3)');
      else ctx.pass('CFG-EXT-ASN1-OK', `Arbitrary extension ${key} ASN1 value parsed`, `${type}:${val}`, 'ASN1_generate_nconf(3)');
      return;
    }
    if (ctx.critical) ctx.info('CFG-EXT-ARBITRARY-CRIT', `Private/arbitrary extension ${key} is critical`, 'Relying parties that do not understand this OID MUST reject the certificate (RFC 5280 §4.2). Mark critical only if that is intended.', 'RFC 5280 §4.2');
    ctx.fail('CFG-EXT-ARBITRARY', `Extension ${key} needs ASN1:<type>:<value> or DER:<hex>`, `Got ${JSON.stringify(v)}.`, 'OpenSSL x509v3_config(5)');
  }

  // ---------------------------------------------------------------------------
  // Extension assignment validator
  // ---------------------------------------------------------------------------

  function validateExtensionSection(report, parsed, aliases, section, role) {
    const state = { section, role, extensions: new Map(), bc: null, ku: null, ski: null, aki: null, sanCritical: false, nameConstraintsCritical: null, policyConstraintsCritical: null, inhibitAnyPolicyCritical: null, policyMappingsCritical: null, ekuAnyCritical: false, tlsFeatureCritical: null, noCheckCritical: null, proxyCritical: null };
    for (const assign of section.assignments) {
      const keyLower = assign.name.toLowerCase();
      let canonical = EXTENSION_KEYS.has(keyLower) ? keyLower : null;
      let resolvedKey = null;
      if (!canonical) {
        resolvedKey = resolveOidToken(assign.name, aliases);
        if (resolvedKey) canonical = 'oid:' + resolvedKey;
      }
      if (!canonical) {
        addCfg(report, 'fail', 'CFG-EXT-NAME', `Unknown extension key "${assign.name}" in [${section.name}]`, 'Use a known OpenSSL x509v3 extension name, a numeric OID, or an OID alias registered in the early [oid_section].', 'OpenSSL x509v3_config(5)', locate(section.name, assign.line));
        continue;
      }
      if (state.extensions.has(canonical)) addCfg(report, 'warn', 'CFG-EXT-DUP', `Extension ${assign.name} assigned more than once in [${section.name}]`, 'The later assignment overrides the earlier one; remove the duplicate.', 'OpenSSL config(5)', locate(section.name, assign.line));
      state.extensions.set(canonical, assign);
      const critInfo = leadingCritical(assign.rawValue);
      const rest = critInfo.rest;
      const ctx = makeExtContext(report, parsed, aliases, section, assign, critInfo.critical, rest);
      const value = unquoteValue(rest);
      const isOidExt = canonical.startsWith('oid:');
      if (isOidExt) { validateArbitraryExtension(ctx, assign.name, rest); continue; }
      switch (canonical) {
        case 'basicconstraints': {
          let fields = [];
          if (ascii(rest).startsWith('@')) {
            const sec = ctx.getSection(ascii(rest).slice(1).trim());
            if (!sec) { ctx.fail('CFG-BC-SECTION', `basicConstraints references missing section [${ascii(rest).slice(1).trim()}]`, '', 'OpenSSL x509v3_config(5)'); break; }
            fields = sec.assignments.map((a) => `${a.name}:${a.value}`);
          } else fields = splitList(ascii(rest));
          let cA = false, pathLen = null, bad = false;
          for (const token of fields) {
            const p = splitFirst(token, ':');
            if (!p) { ctx.fail('CFG-BC-FORMAT', `basicConstraints field ${JSON.stringify(token)} needs KEY:value`, 'Use CA:TRUE|FALSE and optional pathlen:N.', 'RFC 5280 §4.2.1.9'); bad = true; continue; }
            const k = p[0].toLowerCase();
            if (k === 'ca') {
              if (/^true$/i.test(p[1])) cA = true;
              else if (/^false$/i.test(p[1])) cA = false;
              else { ctx.fail('CFG-BC-CA', `basicConstraints CA value must be TRUE or FALSE`, `Got ${JSON.stringify(p[1])}.`, 'RFC 5280 §4.2.1.9'); bad = true; }
            } else if (k === 'pathlen') {
              const n = parseIntStrict(p[1]);
              if (n === null || n < 0) { ctx.fail('CFG-BC-PATHLEN', `basicConstraints pathlen must be a non-negative integer`, `Got ${JSON.stringify(p[1])}.`, 'RFC 5280 §4.2.1.9'); bad = true; }
              else pathLen = n;
            } else { ctx.fail('CFG-BC-FIELD', `Unknown basicConstraints field ${JSON.stringify(p[0])}`, 'Allowed: CA, pathlen.', 'RFC 5280 §4.2.1.9'); bad = true; }
          }
          if (cA && !ctx.critical) ctx.fail('RFC5280-4.2.1.9-CRIT', 'CA basicConstraints is not critical', 'When cA is TRUE and the key signs certificates, RFC 5280 §4.2.1.9 requires basicConstraints to be critical.', 'RFC 5280 §4.2.1.9');
          if (cA && ctx.critical) ctx.pass('RFC5280-4.2.1.9-CRIT-OK', 'CA basicConstraints is critical', 'Correct for a certificate-signing CA.', 'RFC 5280 §4.2.1.9');
          if (pathLen !== null && !cA) ctx.fail('RFC5280-4.2.1.9-PATHLEN', 'pathlen is present with CA:FALSE', 'pathLenConstraint MUST NOT be present unless cA is TRUE and keyUsage asserts keyCertSign.', 'RFC 5280 §4.2.1.9');
          if (cA && pathLen !== null && !bad) ctx.pass('CFG-BC-OK', 'basicConstraints CA with pathlen parsed', `CA:TRUE, pathlen:${pathLen}`, 'RFC 5280 §4.2.1.9');
          else if (!bad) ctx.pass('CFG-BC-OK', 'basicConstraints parsed', `CA:${cA ? 'TRUE' : 'FALSE'}`, 'RFC 5280 §4.2.1.9');
          state.bc = { cA, pathLen, critical: ctx.critical, line: assign.line };
          break;
        }
        case 'keyusage': {
          const tokens = splitList(ascii(rest));
          if (tokens.length === 0) { ctx.fail('CFG-KU-EMPTY', 'keyUsage has no bits', 'Provide at least one usage name.', 'RFC 5280 §4.2.1.3'); break; }
          const usages = [];
          for (const t of tokens) {
            const u = KEY_USAGE_SYNONYMS[t.toLowerCase()];
            if (!u) ctx.fail('CFG-KU-NAME', `Unknown keyUsage name ${JSON.stringify(t)}`, 'Values: digitalSignature, nonRepudiation/contentCommitment, keyEncipherment, dataEncipherment, keyAgreement, keyCertSign, cRLSign, encipherOnly, decipherOnly.', 'RFC 5280 §4.2.1.3');
            else if (usages.includes(u)) ctx.warn('CFG-KU-DUP', `Duplicate keyUsage bit ${u}`, '', 'RFC 5280 §4.2.1.3');
            else usages.push(u);
          }
          if (!ctx.critical) ctx.warn('RFC5280-4.2.1.3-CRIT', 'keyUsage is not critical', 'When present, conforming CAs SHOULD mark keyUsage critical.', 'RFC 5280 §4.2.1.3');
          else ctx.pass('RFC5280-4.2.1.3-CRIT-OK', 'keyUsage is critical', 'Satisfies SHOULD critical.', 'RFC 5280 §4.2.1.3');
          if ((usages.includes('encipherOnly') || usages.includes('decipherOnly')) && !usages.includes('keyAgreement')) ctx.fail('RFC5280-4.2.1.3-ENC', 'encipherOnly/decipherOnly without keyAgreement', 'These bits are only defined when keyAgreement is asserted.', 'RFC 5280 §4.2.1.3');
          if (usages.length) ctx.pass('CFG-KU-OK', 'keyUsage parsed', `${ctx.critical ? 'critical, ' : ''}${usages.join(', ')}`, 'RFC 5280 §4.2.1.3');
          state.ku = { usages, critical: ctx.critical, line: assign.line };
          break;
        }
        case 'extendedkeyusage': {
          const tokens = splitList(ascii(rest));
          if (tokens.length === 0) { ctx.fail('CFG-EKU-EMPTY', 'extendedKeyUsage is empty', 'Provide at least one purpose name or OID.', 'RFC 5280 §4.2.1.12'); break; }
          const seen = new Set();
          let anyEku = false;
          for (const t of tokens) {
            const oid = EKU_SYNONYMS[t.toLowerCase()] || resolveOidToken(t, aliases);
            if (!oid) { ctx.fail('CFG-EKU-NAME', `Unknown extendedKeyUsage value ${JSON.stringify(t)}`, 'Use serverAuth, clientAuth, codeSigning, emailProtection, timeStamping, OCSPSigning, ipsecIKE, msCodeInd, msCodeCom, msCTLSign, msEFS, anyExtendedKeyUsage, or an OID.', 'RFC 5280 §4.2.1.12'); continue; }
            if (seen.has(oid)) ctx.warn('CFG-EKU-DUP', `Duplicate extendedKeyUsage purpose ${core.oidName(oid)}`, '', 'RFC 5280 §4.2.1.12');
            seen.add(oid);
            if (oid === '2.5.29.37.0') anyEku = true;
          }
          if (anyEku && ctx.critical) ctx.warn('RFC5280-4.2.1.12-ANY', 'EKU with anyExtendedKeyUsage is critical', 'Conforming CAs SHOULD NOT mark EKU critical when anyExtendedKeyUsage is present.', 'RFC 5280 §4.2.1.12');
          ctx.pass('CFG-EKU-OK', 'extendedKeyUsage parsed', tokens.join(', '), 'RFC 5280 §4.2.1.12');
          state.ekuAnyCritical = anyEku && ctx.critical;
          break;
        }
        case 'subjectkeyidentifier': {
          const v = ascii(value).toLowerCase();
          if (v === 'none') { ctx.info('CFG-SKI-NONE', 'subjectKeyIdentifier = none', 'The extension will be omitted. RFC 5280 requires SKI in CA certificates.', 'RFC 5280 §4.2.1.2'); state.ski = { value: 'none', critical: ctx.critical, line: assign.line }; }
          else if (v === 'hash') { ctx.pass('CFG-SKI-HASH', 'subjectKeyIdentifier = hash', 'SHA-1 of subjectPublicKey; recommended. RFC 5280 requires CA SKI and non-critical.', 'RFC 5280 §4.2.1.2'); state.ski = { value: 'hash', critical: ctx.critical, line: assign.line }; }
          else if (isHexBytes(value)) { ctx.warn('CFG-SKI-HEX', 'subjectKeyIdentifier uses literal hex', 'Specifying exact keyIdentifier bytes is strongly discouraged; use hash.', 'RFC 5280 §4.2.1.2'); state.ski = { value: 'hex', critical: ctx.critical, line: assign.line }; }
          else ctx.fail('CFG-SKI-VAL', `Invalid subjectKeyIdentifier value ${JSON.stringify(value)}`, 'Use hash, none, or colon-separated/contiguous hex bytes.', 'RFC 5280 §4.2.1.2');
          if (ctx.critical) ctx.fail('RFC5280-4.2.1.2-CRIT', 'subjectKeyIdentifier is marked critical', 'Conforming CAs MUST mark subjectKeyIdentifier NON-critical.', 'RFC 5280 §4.2.1.2');
          break;
        }
        case 'authoritykeyidentifier': {
          let aki = { keyid: false, keyidAlways: false, issuer: false, issuerAlways: false, none: false };
          if (/^none$/i.test(ascii(value))) { aki.none = true; ctx.info('CFG-AKI-NONE', 'authorityKeyIdentifier = none', 'AKI will be omitted; RFC 5280 requires keyIdentifier in CA-issued certificates (self-signed root may omit AKI).', 'RFC 5280 §4.2.1.1'); }
          else {
            for (const token of splitList(ascii(value))) {
              const parts = token.split(':');
              const kw = parts[0].toLowerCase();
              const qual = parts[1] ? parts[1].toLowerCase() : null;
              if (kw !== 'keyid' && kw !== 'issuer') { ctx.fail('CFG-AKI-FIELD', `Unknown authorityKeyIdentifier keyword ${JSON.stringify(token)}`, 'Use keyid, issuer, optional :always or :nonss, or none.', 'RFC 5280 §4.2.1.1'); continue; }
              if (qual && qual !== 'always' && qual !== 'nonss') { ctx.fail('CFG-AKI-QUAL', `Unknown authorityKeyIdentifier qualifier ${JSON.stringify(parts[1])}`, 'Use :always (mandatory) or :nonss (only if not self-signed).', 'OpenSSL x509v3_config(5)'); continue; }
              if (kw === 'keyid') { aki.keyid = true; if (qual === 'always') aki.keyidAlways = true; }
              else { aki.issuer = true; if (qual === 'always') aki.issuerAlways = true; }
            }
            if (!aki.keyid && !aki.issuer) ctx.fail('CFG-AKI-EMPTY', 'authorityKeyIdentifier has no keywords', 'Use keyid, issuer, or none.', 'RFC 5280 §4.2.1.1');
            else ctx.pass('CFG-AKI-OK', 'authorityKeyIdentifier parsed', `keyid${aki.keyidAlways ? ':always' : ''}${aki.keyid && aki.issuer ? ', ' : ''}issuer${aki.issuerAlways ? ':always' : ''}`.replace(/^, /, ''), 'RFC 5280 §4.2.1.1');
          }
          if (ctx.critical) ctx.fail('RFC5280-4.2.1.1-CRIT', 'authorityKeyIdentifier is marked critical', 'Conforming CAs MUST mark authorityKeyIdentifier NON-critical.', 'RFC 5280 §4.2.1.1');
          state.aki = { ...aki, critical: ctx.critical, line: assign.line };
          break;
        }
        case 'subjectaltname': {
          state.sanCritical = ctx.critical;
          if (ctx.critical) ctx.warn('RFC5280-4.2.1.6-CRIT', 'subjectAltName is critical', 'RFC 5280 §4.2.1.6: SAN MUST be critical only when the subject DN is empty; with a non-empty subject, conforming CAs SHOULD mark it non-critical. A CSR/leaf config normally has a non-empty subject.', 'RFC 5280 §4.2.1.6');
          else ctx.pass('RFC5280-4.2.1.6-CRIT-OK', 'subjectAltName is non-critical', 'Correct for a certificate with a non-empty subject DN.', 'RFC 5280 §4.2.1.6');
          validateGeneralNamesValue(ctx, rest, 'subjectAltName');
          break;
        }
        case 'issueraltname': {
          if (ctx.critical) ctx.warn('RFC5280-4.2.1.7-CRIT', 'issuerAltName is critical', 'RFC 5280 §4.2.1.7: where present, conforming CAs SHOULD mark issuerAltName non-critical.', 'RFC 5280 §4.2.1.7');
          else ctx.pass('RFC5280-4.2.1.7-CRIT-OK', 'issuerAltName is non-critical', 'Correct per RFC 5280 recommendation.', 'RFC 5280 §4.2.1.7');
          validateGeneralNamesValue(ctx, rest, 'issuerAltName', { allowEmailCopy: false, allowIssuerCopy: true });
          break;
        }
        case 'authorityinfoaccess':
        case 'subjectinfoaccess': {
          const label = EXT_NAMES[canonical];
          if (ctx.critical) ctx.fail(`${canonical}-CRIT`, `${label} is marked critical`, `Conforming CAs MUST mark ${label} NON-critical (RFC 5280 §4.2.2).`, canonical === 'authorityinfoaccess' ? 'RFC 5280 §4.2.2.1' : 'RFC 5280 §4.2.2.2');
          else ctx.pass(`${canonical}-CRIT-OK`, `${label} is non-critical`, 'Correct per RFC 5280.', canonical === 'authorityinfoaccess' ? 'RFC 5280 §4.2.2.1' : 'RFC 5280 §4.2.2.2');
          validateAccessInfoValue(ctx, rest, label, canonical === 'authorityinfoaccess');
          break;
        }
        case 'crldistributionpoints': {
          if (ctx.critical) ctx.warn('RFC5280-4.2.1.13-CRIT', 'crlDistributionPoints is critical', 'The cRLDistributionPoints extension SHOULD be non-critical (RFC 5280 §4.2.1.13).', 'RFC 5280 §4.2.1.13');
          else ctx.pass('RFC5280-4.2.1.13-CRIT-OK', 'crlDistributionPoints is non-critical', 'Satisfies SHOULD non-critical.', 'RFC 5280 §4.2.1.13');
          validateCrlDpValue(ctx, rest, 'crlDistributionPoints');
          break;
        }
        case 'freshestcrl': {
          if (ctx.critical) ctx.fail('RFC5280-4.2.1.15-CRIT', 'freshestCRL is critical', 'Conforming CAs MUST mark freshestCRL NON-critical.', 'RFC 5280 §4.2.1.15');
          else ctx.pass('RFC5280-4.2.1.15-CRIT-OK', 'freshestCRL is non-critical', 'Correct per RFC 5280.', 'RFC 5280 §4.2.1.15');
          validateCrlDpValue(ctx, rest, 'freshestCRL');
          break;
        }
        case 'issuingdistributionpoint': {
          if (!ctx.critical) ctx.fail('RFC5280-5.2.5-CRIT', 'issuingDistributionPoint is not critical', 'The issuing distribution point is a critical CRL extension (RFC 5280 §5.2.5).', 'RFC 5280 §5.2.5');
          else ctx.pass('RFC5280-5.2.5-CRIT-OK', 'issuingDistributionPoint is critical', 'Correct per RFC 5280.', 'RFC 5280 §5.2.5');
          if (role !== 'CRL extension profile' && !section.name.toLowerCase().includes('crl')) ctx.warn('CFG-IDP-ROLE', 'issuingDistributionPoint should only be in a CRL extension profile', 'This extension is valid only in CRLs, not certificates.', 'RFC 5280 §5.2.5');
          const v = ascii(rest);
          if (!v.startsWith('@')) { ctx.fail('CFG-IDP-AT', 'issuingDistributionPoint needs @section_name', 'OpenSSL x509v3_config(5) passes the section name with @ for issuingDistributionPoint.', 'OpenSSL x509v3_config(5)'); break; }
          const sec = ctx.getSection(v.slice(1).trim());
          if (!sec) { ctx.fail('CFG-IDP-SECTION', `issuingDistributionPoint references missing section [${v.slice(1).trim()}]`, '', 'OpenSSL x509v3_config(5)'); break; }
          let only = false, onlyCA = false, full = false, rel = false, nonEmpty = false;
          for (const a of sec.assignments) {
            const k = a.name.toLowerCase();
            if (k === 'fullname') { full = true; nonEmpty = true; if (a.value.startsWith('@')) { if (!ctx.getSection(a.value.slice(1).trim())) ctx.fail('CFG-IDP-FULL', `[${sec.name}] fullname references missing section [${a.value.slice(1).trim()}]`, '', 'OpenSSL x509v3_config(5)', locate(sec.name, a.line)); } else validateGeneralNamesValue(ctx, a.value, 'issuingDistributionPoint.fullname', { allowEmailCopy: false }); }
            else if (k === 'relativename') { rel = true; nonEmpty = true; if (!ctx.getSection(a.value)) ctx.fail('CFG-IDP-REL', `[${sec.name}] relativename references missing section [${a.value}]`, 'The value names a section holding the DN fragment.', 'OpenSSL x509v3_config(5)', locate(sec.name, a.line)); }
            else if (k === 'onlyuser' || k === 'onlyca' || k === 'indirectcrl' || k === 'onlyattr') {
              nonEmpty = true;
              if (!/^(true|false)$/i.test(a.value)) ctx.fail('CFG-IDP-BOOL', `[${sec.name}] ${a.name} must be TRUE or FALSE`, `Got ${JSON.stringify(a.value)}.`, 'RFC 5280 §5.2.5', locate(sec.name, a.line));
              if (k === 'onlyuser' && /^true$/i.test(a.value)) only = true;
              if (k === 'onlyca' && /^true$/i.test(a.value)) onlyCA = true;
            } else if (k === 'onlysomereasons') {
              nonEmpty = true;
              const rs = splitList(a.value);
              if (rs.length === 0) ctx.fail('CFG-IDP-REASONS', `[${sec.name}] onlysomereasons is empty`, 'List reason names.', 'RFC 5280 §5.2.5', locate(sec.name, a.line));
              for (const r of rs) if (!REASON_NAMES.has(r.toLowerCase())) ctx.fail('CFG-IDP-REASON', `[${sec.name}] unknown reason ${JSON.stringify(r)}`, 'Use keyCompromise, CACompromise, affiliationChanged, superseded, cessationOfOperation, certificateHold, privilegeWithdrawn, AACompromise.', 'RFC 5280 §5.2.5', locate(sec.name, a.line));
            } else ctx.fail('CFG-IDP-FIELD', `[${sec.name}] unknown IDP field "${a.name}"`, 'Allowed: fullname, relativename, onlyuser, onlyCA, onlysomereasons, indirectCRL, onlyattr.', 'RFC 5280 §5.2.5', locate(sec.name, a.line));
          }
          if (only && onlyCA) ctx.fail('RFC5280-5.2.5-ONLYBOTH', `[${sec.name}] sets both onlyuser and onlyCA TRUE`, 'A CRL cannot contain both only user and only CA certificates.', 'RFC 5280 §5.2.5', locate(sec.name, sec.line));
          if (full && rel) ctx.fail('CFG-IDP-BOTH', `[${sec.name}] has both fullname and relativename`, 'Choose one DistributionPointName alternative.', 'RFC 5280 §5.2.5', locate(sec.name, sec.line));
          if (!nonEmpty) ctx.fail('RFC5280-5.2.5-EMPTY', `[${sec.name}] IDP section is empty`, 'IDP must contain at least one field; an empty IDP is not allowed.', 'RFC 5280 §5.2.5', locate(sec.name, sec.line));
          ctx.pass('CFG-IDP-OK', `issuingDistributionPoint section [${sec.name}] parsed`, `${sec.assignments.length} field(s).`, 'RFC 5280 §5.2.5');
          break;
        }
        case 'certificatepolicies': {
          validatePoliciesValue(ctx, rest);
          break;
        }
        case 'policyconstraints': {
          state.policyConstraintsCritical = ctx.critical;
          if (!ctx.critical) ctx.fail('RFC5280-4.2.1.11-CRIT', 'policyConstraints is not critical', 'Conforming CAs MUST mark policyConstraints CRITICAL (RFC 5280 §4.2.1.11).', 'RFC 5280 §4.2.1.11');
          else ctx.pass('RFC5280-4.2.1.11-CRIT-OK', 'policyConstraints is critical', 'Correct per RFC 5280.', 'RFC 5280 §4.2.1.11');
          const tokens = splitList(ascii(rest));
          let count = 0;
          for (const token of tokens) {
            const p = splitFirst(token, ':');
            if (!p) { ctx.fail('CFG-PC-FORMAT', `policyConstraints entry ${JSON.stringify(token)} needs key:N`, 'Use requireExplicitPolicy:N or inhibitPolicyMapping:N.', 'RFC 5280 §4.2.1.11'); continue; }
            const k = p[0].toLowerCase();
            if (k !== 'requireexplicitpolicy' && k !== 'inhibitpolicymapping') { ctx.fail('CFG-PC-KEY', `Unknown policyConstraints key ${JSON.stringify(p[0])}`, 'Allowed: requireExplicitPolicy, inhibitPolicyMapping.', 'RFC 5280 §4.2.1.11'); continue; }
            const n = parseIntStrict(p[1]);
            if (n === null || n < 0) { ctx.fail('CFG-PC-VAL', `policyConstraints ${p[0]} must be a non-negative integer`, `Got ${JSON.stringify(p[1])}.`, 'RFC 5280 §4.2.1.11'); continue; }
            count++;
          }
          if (count === 0) ctx.fail('RFC5280-4.2.1.11-EMPTY', 'policyConstraints has no valid fields', 'Conforming CAs MUST NOT issue an empty policyConstraints sequence.', 'RFC 5280 §4.2.1.11');
          else ctx.pass('CFG-PC-OK', 'policyConstraints parsed', `${count} field(s).`, 'RFC 5280 §4.2.1.11');
          break;
        }
        case 'policymappings': {
          state.policyMappingsCritical = ctx.critical;
          if (!ctx.critical) ctx.warn('RFC5280-4.2.1.5-CRIT', 'policyMappings is not critical', 'Conforming CAs SHOULD mark policyMappings critical (RFC 5280 §4.2.1.5).', 'RFC 5280 §4.2.1.5');
          else ctx.pass('RFC5280-4.2.1.5-CRIT-OK', 'policyMappings is critical', 'Satisfies SHOULD critical.', 'RFC 5280 §4.2.1.5');
          const tokens = splitList(ascii(rest));
          if (tokens.length === 0) { ctx.fail('CFG-PM-EMPTY', 'policyMappings is empty', 'Provide issuerOID:subjectOID pairs.', 'RFC 5280 §4.2.1.5'); break; }
          for (const token of tokens) {
            const p = splitFirst(token, ':');
            if (!p) { ctx.fail('CFG-PM-FORMAT', `policyMappings entry ${JSON.stringify(token)} needs issuerOID:subjectOID`, '', 'RFC 5280 §4.2.1.5'); continue; }
            const a = resolveOidToken(p[0], aliases), b = resolveOidToken(p[1], aliases);
            if (!a || !b) { ctx.fail('CFG-PM-OID', `policyMappings entry ${JSON.stringify(token)} contains an invalid OID`, 'Both sides must be numeric OIDs or registered aliases.', 'RFC 5280 §4.2.1.5'); continue; }
            if (a === '2.5.29.32.0' || b === '2.5.29.32.0') ctx.fail('RFC5280-4.2.1.5-ANY', 'policyMappings maps anyPolicy', 'Policies MUST NOT be mapped to or from anyPolicy (2.5.29.32.0).', 'RFC 5280 §4.2.1.5');
            else ctx.pass('CFG-PM-OK', `policy mapping ${a}:${b} accepted`, 'Pair syntax valid and neither side is anyPolicy.', 'RFC 5280 §4.2.1.5');
          }
          break;
        }
        case 'inhibitanypolicy': {
          state.inhibitAnyPolicyCritical = ctx.critical;
          if (!ctx.critical) ctx.fail('RFC5280-4.2.1.14-CRIT', 'inhibitAnyPolicy is not critical', 'Conforming CAs MUST mark inhibitAnyPolicy CRITICAL (RFC 5280 §4.2.1.14).', 'RFC 5280 §4.2.1.14');
          else ctx.pass('RFC5280-4.2.1.14-CRIT-OK', 'inhibitAnyPolicy is critical', 'Correct per RFC 5280.', 'RFC 5280 §4.2.1.14');
          const n = parseIntStrict(value);
          if (n === null || n < 0) ctx.fail('CFG-IAP-VAL', `inhibitAnyPolicy must be a non-negative integer`, `Got ${JSON.stringify(value)}.`, 'RFC 5280 §4.2.1.14');
          else ctx.pass('CFG-IAP-OK', 'inhibitAnyPolicy parsed', `SkipCerts=${n}`, 'RFC 5280 §4.2.1.14');
          break;
        }
        case 'nameconstraints': {
          state.nameConstraintsCritical = ctx.critical;
          if (!ctx.critical) ctx.fail('RFC5280-4.2.1.10-CRIT', 'nameConstraints is not critical', 'Conforming CAs MUST mark nameConstraints CRITICAL (RFC 5280 §4.2.1.10).', 'RFC 5280 §4.2.1.10');
          else ctx.pass('RFC5280-4.2.1.10-CRIT-OK', 'nameConstraints is critical', 'Correct per RFC 5280.', 'RFC 5280 §4.2.1.10');
          validateNameConstraintsValue(ctx, rest);
          break;
        }
        case 'tlsfeature': {
          state.tlsFeatureCritical = ctx.critical;
          if (ctx.critical) ctx.warn('RFC7633-CRIT', 'tlsfeature is critical', 'RFC 7633 §3: the TLS feature extension SHOULD NOT be marked critical (legacy clients reject it).', 'RFC 7633 §3');
          else ctx.pass('RFC7633-CRIT-OK', 'tlsfeature is non-critical', 'Correct per RFC 7633 recommendation.', 'RFC 7633 §3');
          const tokens = splitList(ascii(rest));
          if (tokens.length === 0) ctx.fail('CFG-TLSF-EMPTY', 'tlsfeature is empty', 'Use status_request (5), status_request_v2 (17), or numeric TLS ExtensionType IDs.', 'RFC 7633 §3');
          for (const t of tokens) {
            if (/^(status_request|status_request_v2)$/i.test(t)) continue;
            const n = parseIntStrict(t);
            if (n === null || n < 0 || n > 65535) ctx.fail('CFG-TLSF-VAL', `Invalid tlsfeature value ${JSON.stringify(t)}`, 'Use status_request, status_request_v2, or an integer 0..65535.', 'RFC 7633 §3');
          }
          if (tokens.length) ctx.pass('CFG-TLSF-OK', 'tlsfeature parsed', tokens.join(', '), 'RFC 7633 §3');
          break;
        }
        case 'nocheck': {
          state.noCheckCritical = ctx.critical;
          if (ctx.critical) ctx.warn('RFC6960-NOCHECK-CRIT', 'noCheck is critical', 'RFC 6960 §4.2.2.2.1: id-pkix-ocsp-nocheck SHOULD be non-critical.', 'RFC 6960 §4.2.2.2.1');
          else ctx.pass('RFC6960-NOCHECK-CRIT-OK', 'noCheck is non-critical', 'Correct per RFC 6960 recommendation.', 'RFC 6960 §4.2.2.2.1');
          ctx.info('CFG-NOCHECK-VAL', 'noCheck OpenSSL placeholder accepted', 'OpenSSL ignores this config value and DER-encodes the extension as ASN.1 NULL; RFC 6960 limits it to OCSP responder certificates.', 'RFC 6960 §4.2.2.2.1');
          break;
        }
        case 'proxycertinfo': {
          state.proxyCritical = ctx.critical;
          if (!ctx.critical) ctx.fail('RFC3820-CRIT', 'proxyCertInfo is not critical', 'RFC 3820 §3.8: a Proxy Certificate MUST mark proxyCertInfo critical.', 'RFC 3820 §3.8');
          else ctx.pass('RFC3820-CRIT-OK', 'proxyCertInfo is critical', 'Correct per RFC 3820.', 'RFC 3820 §3.8');
          validateProxyCertInfoValue(ctx, rest);
          break;
        }
        case 'nscerttype': {
          ctx.warn('NETSCAPE-EXT', 'nsCertType is a deprecated non-standard extension', 'Not defined by RFC 5280; modern validators may ignore it. Prefer basicConstraints/keyUsage/extendedKeyUsage.', 'RFC 5280 §4.2 (not defined)');
          const allowed = new Set(['client', 'server', 'email', 'objsign', 'reserved', 'sslcert', 'sslca', 'emailca', 'objca']);
          for (const t of splitList(ascii(rest))) if (!allowed.has(t.toLowerCase())) ctx.fail('CFG-NS-VAL', `Unknown nsCertType flag ${JSON.stringify(t)}`, 'Allowed: client, server, email, objsign, reserved, sslCA, emailCA, objCA.', 'Legacy Netscape extension');
          ctx.info('CFG-NS-OK', 'nsCertType flags parsed', ascii(rest), 'Legacy Netscape extension');
          break;
        }
        case 'nscomment':
        case 'nsbaseurl':
        case 'nsrevocationurl':
        case 'nscarevocationurl':
        case 'nsrenewalurl':
        case 'nscapolicyurl':
        case 'nssslservername': {
          ctx.warn('NETSCAPE-EXT', `${EXT_NAMES[canonical]} is a deprecated non-standard extension`, 'Not defined by RFC 5280; kept only for legacy clients. Prefer standard extensions.', 'RFC 5280 §4.2 (not defined)');
          if (ascii(rest).length === 0) ctx.fail('CFG-NS-VAL', `${EXT_NAMES[canonical]} has no value`, 'Provide a string value (quote if it contains spaces or #).', 'Legacy Netscape extension');
          else ctx.info('CFG-NS-OK', `${EXT_NAMES[canonical]} parsed`, ascii(rest), 'Legacy Netscape extension');
          break;
        }
        default:
          break;
      }
    }
    // Cross-extension rules for the profile.
    if (state.bc && state.bc.cA) {
      if (state.ku) {
        if (!state.ku.usages.includes('keyCertSign') && !state.ku.usages.includes('cRLSign')) addCfg(report, 'fail', 'RFC5280-4.2.1.3-CA', `[${section.name}] CA profile keyUsage has neither keyCertSign nor cRLSign`, 'A CA key should assert keyCertSign and/or cRLSign.', 'RFC 5280 §4.2.1.3', locate(section.name, state.ku.line));
        else if (state.bc.pathLen !== null && !state.ku.usages.includes('keyCertSign')) addCfg(report, 'fail', 'RFC5280-4.2.1.9-PATHLEN-KU', `[${section.name}] pathlen requires keyUsage keyCertSign`, 'CAs MUST NOT include pathLenConstraint unless cA is TRUE and keyUsage asserts keyCertSign.', 'RFC 5280 §4.2.1.9', locate(section.name, state.bc.line));
        else addCfg(report, 'pass', 'CFG-PROFILE-CA-KU', `[${section.name}] CA profile keyUsage is consistent`, state.ku.usages.join(', '), 'RFC 5280 §4.2.1.3, §4.2.1.9', locate(section.name, state.ku.line));
      } else {
        addCfg(report, 'fail', 'RFC5280-4.2.1.3-CA', `[${section.name}] CA profile lacks keyUsage`, 'CA certificates used to validate certificates or CRLs MUST include keyUsage; add keyUsage = critical, keyCertSign, cRLSign.', 'RFC 5280 §4.2.1.3', locate(section.name, state.bc.line));
      }
      if (!state.ski) addCfg(report, 'fail', 'RFC5280-4.2.1.2-CA', `[${section.name}] CA profile lacks subjectKeyIdentifier`, 'SKI MUST appear in all conforming CA certificates; add subjectKeyIdentifier = hash.', 'RFC 5280 §4.2.1.2', locate(section.name, state.bc.line));
      else if (state.ski.value === 'none') addCfg(report, 'fail', 'RFC5280-4.2.1.2-CA', `[${section.name}] CA profile sets subjectKeyIdentifier = none`, 'SKI MUST appear in all conforming CA certificates. Use hash.', 'RFC 5280 §4.2.1.2', locate(section.name, state.ski.line));
      else if (state.ski.critical) addCfg(report, 'fail', 'RFC5280-4.2.1.2-CRIT', `[${section.name}] CA profile SKI is critical`, 'Conforming CAs MUST mark subjectKeyIdentifier non-critical.', 'RFC 5280 §4.2.1.2', locate(section.name, state.ski.line));
      else addCfg(report, 'pass', 'CFG-PROFILE-CA-SKI', `[${section.name}] CA profile has non-critical SKI`, state.ski.value, 'RFC 5280 §4.2.1.2', locate(section.name, state.ski.line));
    } else if (state.bc && !state.bc.cA && state.ku && state.ku.usages.includes('keyCertSign')) {
      addCfg(report, 'fail', 'RFC5280-4.2.1.3-KCS', `[${section.name}] keyCertSign set in a CA:FALSE profile`, 'keyCertSign MUST NOT be asserted unless basicConstraints cA is TRUE.', 'RFC 5280 §4.2.1.3, §4.2.1.9', locate(section.name, state.ku.line));
    } else if (!state.bc && state.ku && state.ku.usages.includes('keyCertSign')) {
      addCfg(report, 'fail', 'RFC5280-4.2.1.3-KCS', `[${section.name}] keyCertSign set without basicConstraints`, 'keyCertSign requires basicConstraints CA:TRUE.', 'RFC 5280 §4.2.1.3, §4.2.1.9', locate(section.name, state.ku.line));
    }
    if (state.aki && state.aki.keyidAlways && state.ski && state.ski.value === 'none') addCfg(report, 'fail', 'CFG-AKI-SKI-CONFLICT', `[${section.name}] AKI keyid:always conflicts with SKI none`, 'keyid:always fails when no issuer SKI exists; do not omit SKI on a CA that issues certificates.', 'RFC 5280 §4.2.1.1', locate(section.name, state.aki.line));
    if (state.aki && state.aki.none && state.bc && state.bc.cA) addCfg(report, 'warn', 'CFG-AKI-NONE-CA', `[${section.name}] CA profile omits AKI`, 'A self-signed root may omit AKI, but a subordinate CA certificate should include AKI.', 'RFC 5280 §4.2.1.1', locate(section.name, state.aki.line));
    if (section.assignments.length === 0) addCfg(report, 'info', 'CFG-EXT-EMPTY-SECTION', `[${section.name}] has no active extension assignments`, 'All examples are commented out; nothing will be added from this section.', 'OpenSSL x509v3_config(5)', locate(section.name, section.line));
    else addCfg(report, 'pass', 'CFG-EXT-SECTION-OK', `[${section.name}] extension profile parsed`, `${state.extensions.size} extension(s) checked.`, 'OpenSSL x509v3_config(5)', locate(section.name, section.line));
  }

  // ---------------------------------------------------------------------------
  // Public entry point
  // ---------------------------------------------------------------------------

  function checkOpenSslConfig(input) {
    const report = createReportCompat('config', 'OpenSSL configuration');
    report.limitations = [
      'Checks active (uncommented) configuration only. Commented examples are documentation and are ignored.',
      'This is a static config(5)/x509v3_config(5) and RFC-oriented checker: it does not execute OpenSSL, resolve .include files or external oid_file data, read filesystem paths, validate cryptographic key material, or inspect the DER that a particular OpenSSL version would emit.',
      'Profile-level verdicts assume the active extension sections are used as certificate/CSR/CRL templates. RFC compliance of issued artifacts can be confirmed with the certificate and CRL checkers in this tool.',
    ];
    const text = typeof input === 'string' ? input : new TextDecoder('utf-8', { fatal: false }).decode(input instanceof Uint8Array ? input : new Uint8Array(input || 0));
    const parsed = parseOpenSslConfig(text);
    const loc = (line) => `line ${line}`;
    for (const err of parsed.errors) addCfg(report, 'fail', 'CFG-SYNTAX', 'Configuration syntax error', err.message, 'OpenSSL config(5)', loc(err.line));
    for (const warn of parsed.warnings) addCfg(report, 'warn', 'CFG-SYNTAX-WARN', 'Configuration parser warning', warn.message, 'OpenSSL config(5)', loc(warn.line));
    for (const dir of parsed.directives) {
      if (dir.kind === 'include') addCfg(report, 'info', 'CFG-INCLUDE', `.include ${dir.arg} was not resolved`, 'The browser checker cannot read other local files. Included sections/aliases are not checked; verify them separately.', 'OpenSSL config(5)', loc(dir.line));
      else addCfg(report, 'info', 'CFG-PRAGMA', `.pragma ${dir.arg} recognised`, 'Pragma affects OpenSSL path/variable parsing; no file I/O is performed here.', 'OpenSSL config(5)', loc(dir.line));
    }
    if (parsed.errors.length) {
      report.coverage = ['config(5) syntax parsing (errors prevent further checks)'];
      return finalizeCompat(report);
    }
    const aliases = collectAliases(report, parsed);
    addOverviewCompat(report, 'Sections', parsed.sectionOrder.filter((n) => n !== '').map((n) => `[${n}]`).join(', ') || '(none)');
    addOverviewCompat(report, 'Active assignments', String(Array.from(parsed.sections.values()).reduce((n, s) => n + s.assignments.length, 0)));
    addOverviewCompat(report, 'OID aliases', aliases.size ? Array.from(aliases, ([k, v]) => `${k}=${v}`).join(', ') : '(none)');
    addOverviewCompat(report, 'Directives', parsed.directives.length ? `${parsed.directives.length} .include/.pragma directive(s)` : '(none)');
    const defaultOid = getAssignment(parsed, '', 'oid_section');
    const req = parsed.sections.get('req');
    if (req) validateReqSection(report, parsed, req, aliases);
    else addCfg(report, 'info', 'CFG-REQ-ABSENT', 'No [req] section', 'Only certificate/DN/CA sections will be checked; this may be a CA-only or fragment config.', 'OpenSSL req(1)', '');
    const caSec = parsed.sections.get('ca');
    if (caSec) validateCaSection(report, parsed, caSec, aliases);
    // Collect extension sections referenced by req/ca and any standalone extension-looking sections.
    const targetRoles = new Map();
    if (req) {
      const re = req.byName.get('req_extensions');
      if (re && parsed.sections.has(re.value)) targetRoles.set(re.value, 'CSR request profile');
      const xe = req.byName.get('x509_extensions');
      if (xe && parsed.sections.has(xe.value)) targetRoles.set(xe.value, 'certificate profile');
    }
    if (caSec) {
      const def = caSec.byName.get('default_ca');
      const ca = def ? parsed.sections.get(def.value) : null;
      if (ca) {
        const xe = ca.byName.get('x509_extensions');
        if (xe && parsed.sections.has(xe.value)) targetRoles.set(xe.value, 'certificate profile');
        const ce = ca.byName.get('crl_extensions');
        if (ce && parsed.sections.has(ce.value)) targetRoles.set(ce.value, 'CRL extension profile');
      }
    }
    const structural = new Set(['', 'req', 'ca', 'oid_section']);
    if (defaultOid) structural.add(defaultOid.value);
    if (caSec) {
      const def = caSec.byName.get('default_ca');
      if (def) structural.add(def.value);
      const ca = def ? parsed.sections.get(def.value) : null;
      if (ca && ca.byName.get('policy')) structural.add(ca.byName.get('policy').value);
    }
    if (req && req.byName.get('distinguished_name')) structural.add(req.byName.get('distinguished_name').value);
    if (req && req.byName.get('attributes')) structural.add(req.byName.get('attributes').value);
    for (const name of parsed.sectionOrder) {
      if (targetRoles.has(name) || structural.has(name)) continue;
      const sec = parsed.sections.get(name);
      const looksLikeExt = sec.assignments.some((a) => EXTENSION_KEYS.has(a.name.toLowerCase()) || resolveOidToken(a.name, aliases));
      if (looksLikeExt) targetRoles.set(name, 'extension section');
    }
    for (const [secName, role] of targetRoles.entries()) {
      validateExtensionSection(report, parsed, aliases, parsed.sections.get(secName), role);
    }
    // Check referenced sub-sections that are not extension sections (DN / policy / attributes handled above).
    report.coverage = [
      'config(5) syntax: sections, assignments, comments, quoting, backslash continuation, variables, .include/.pragma, duplicate-key warnings',
      '[req]: prompt/utf8/string_mask/bits/passwords/DN/attributes/extension references',
      '[ca] and [CA_default]: required fields, validity, CRL number/AKI, policy rules, copy_extensions, display options',
      'DN sections: known attributes, custom OID aliases, repeated fields, countryName/email constraints, prompt mode',
      'X.509v3 extension syntax and RFC criticality/value checks for certificate, CSR and CRL templates',
    ];
    return finalizeCompat(report);
  }

  return {
    parseOpenSslConfig,
    checkOpenSslConfig,
    EXTENSION_KEYS,
  };
});
