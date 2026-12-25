/*
 * rfc-core.js - local-only X.509 certificate and CRL parser/checker.
 *
 * Pure JavaScript, no dependencies, no network access. It parses DER (or PEM)
 * and checks structural and extension rules from RFC 5280 (updated by RFC
 * 6818), plus extension-specific RFCs where noted. It is a static conformance
 * helper, not a path validator: it cannot establish trust or check revocation.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.RfcCheckerCore = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const MAX_INPUT_BYTES = 1024 * 1024;
  const MAX_DER_DEPTH = 64;
  const MAX_TLV_NODES = 30000;

  const OID_NAMES = {
    // Signature / key algorithms
    '1.2.840.113549.1.1.1': 'RSA',
    '1.2.840.113549.1.1.2': 'MD2-with-RSA',
    '1.2.840.113549.1.1.4': 'MD5-with-RSA',
    '1.2.840.113549.1.1.5': 'SHA1-with-RSA',
    '1.2.840.113549.1.1.10': 'RSASSA-PSS',
    '1.2.840.113549.1.1.11': 'SHA256-with-RSA',
    '1.2.840.113549.1.1.12': 'SHA384-with-RSA',
    '1.2.840.113549.1.1.13': 'SHA512-with-RSA',
    '1.2.840.113549.1.1.14': 'SHA224-with-RSA',
    '1.2.840.113549.1.1.15': 'SHA512-224-with-RSA',
    '1.2.840.113549.1.1.16': 'SHA512-256-with-RSA',
    '2.16.840.1.101.3.4.3.13': 'RSA-SHA3-224',
    '2.16.840.1.101.3.4.3.14': 'RSA-SHA3-256',
    '2.16.840.1.101.3.4.3.15': 'RSA-SHA3-384',
    '2.16.840.1.101.3.4.3.16': 'RSA-SHA3-512',
    '1.2.840.10045.2.1': 'EC',
    '1.2.840.10045.4.1': 'ECDSA-SHA1',
    '1.2.840.10045.4.3.1': 'ECDSA-SHA224',
    '1.2.840.10045.4.3.2': 'ECDSA-SHA256',
    '1.2.840.10045.4.3.3': 'ECDSA-SHA384',
    '1.2.840.10045.4.3.4': 'ECDSA-SHA512',
    '2.16.840.1.101.3.4.3.9': 'ECDSA-SHA3-224',
    '2.16.840.1.101.3.4.3.10': 'ECDSA-SHA3-256',
    '2.16.840.1.101.3.4.3.11': 'ECDSA-SHA3-384',
    '2.16.840.1.101.3.4.3.12': 'ECDSA-SHA3-512',
    '1.3.101.110': 'X25519',
    '1.3.101.111': 'X448',
    '1.3.101.112': 'Ed25519',
    '1.3.101.113': 'Ed448',
    '1.2.840.113549.1.1.7': 'RSAES-OAEP',
    '2.16.840.1.101.3.4.3.17': 'ML-DSA-44',
    '2.16.840.1.101.3.4.3.18': 'ML-DSA-65',
    '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
    '2.16.840.1.101.3.4.3.20': 'SLH-DSA-SHA2-128s',
    '2.16.840.1.101.3.4.3.21': 'SLH-DSA-SHA2-128f',
    '2.16.840.1.101.3.4.3.22': 'SLH-DSA-SHA2-192s',
    '2.16.840.1.101.3.4.3.23': 'SLH-DSA-SHA2-192f',
    '2.16.840.1.101.3.4.3.24': 'SLH-DSA-SHA2-256s',
    '2.16.840.1.101.3.4.3.25': 'SLH-DSA-SHA2-256f',
    '2.16.840.1.101.3.4.3.26': 'SLH-DSA-SHAKE-128s',
    '2.16.840.1.101.3.4.3.27': 'SLH-DSA-SHAKE-128f',
    '2.16.840.1.101.3.4.3.28': 'SLH-DSA-SHAKE-192s',
    '2.16.840.1.101.3.4.3.29': 'SLH-DSA-SHAKE-192f',
    '2.16.840.1.101.3.4.3.30': 'SLH-DSA-SHAKE-256s',
    '2.16.840.1.101.3.4.3.31': 'SLH-DSA-SHAKE-256f',
    '2.16.840.1.101.3.4.4.1': 'ML-KEM-512',
    '2.16.840.1.101.3.4.4.2': 'ML-KEM-768',
    '2.16.840.1.101.3.4.4.3': 'ML-KEM-1024',
    // Named curves
    '1.2.840.10045.3.1.7': 'P-256 (prime256v1)',
    '1.3.132.0.34': 'P-384 (secp384r1)',
    '1.3.132.0.35': 'P-521 (secp521r1)',
    '1.3.132.0.10': 'secp256k1',
    '1.3.36.3.3.2.8.1.1.7': 'brainpoolP256r1',
    '1.3.36.3.3.2.8.1.1.11': 'brainpoolP384r1',
    '1.3.36.3.3.2.8.1.1.13': 'brainpoolP512r1',
    // DN attributes
    '2.5.4.3': 'CN',
    '2.5.4.4': 'SN',
    '2.5.4.5': 'serialNumber',
    '2.5.4.6': 'C',
    '2.5.4.7': 'L',
    '2.5.4.8': 'ST',
    '2.5.4.9': 'street',
    '2.5.4.10': 'O',
    '2.5.4.11': 'OU',
    '2.5.4.12': 'title',
    '2.5.4.13': 'description',
    '2.5.4.15': 'businessCategory',
    '2.5.4.17': 'postalCode',
    '2.5.4.41': 'name',
    '2.5.4.42': 'givenName',
    '2.5.4.43': 'initials',
    '2.5.4.44': 'generationQualifier',
    '2.5.4.45': 'x500UniqueIdentifier',
    '2.5.4.46': 'dnQualifier',
    '2.5.4.65': 'pseudonym',
    '2.5.4.97': 'organizationIdentifier',
    '1.2.840.113549.1.9.1': 'emailAddress',
    '1.2.840.113549.1.9.2': 'unstructuredName',
    '1.2.840.113549.1.9.7': 'challengePassword',
    '1.2.840.113549.1.9.14': 'extensionRequest',
    '0.9.2342.19200300.100.1.1': 'UID',
    '0.9.2342.19200300.100.1.25': 'DC',
    '1.3.6.1.4.1.311.60.2.1.1': 'jurisdictionL',
    '1.3.6.1.4.1.311.60.2.1.2': 'jurisdictionST',
    '1.3.6.1.4.1.311.60.2.1.3': 'jurisdictionC',
    // Extensions
    '2.5.29.14': 'subjectKeyIdentifier',
    '2.5.29.15': 'keyUsage',
    '2.5.29.16': 'privateKeyUsagePeriod',
    '2.5.29.17': 'subjectAltName',
    '2.5.29.18': 'issuerAltName',
    '2.5.29.19': 'basicConstraints',
    '2.5.29.20': 'cRLNumber',
    '2.5.29.21': 'cRLReason',
    '2.5.29.23': 'holdInstructionCode',
    '2.5.29.24': 'invalidityDate',
    '2.5.29.27': 'deltaCRLIndicator',
    '2.5.29.28': 'issuingDistributionPoint',
    '2.5.29.29': 'certificateIssuer',
    '2.5.29.30': 'nameConstraints',
    '2.5.29.31': 'crlDistributionPoints',
    '2.5.29.32': 'certificatePolicies',
    '2.5.29.33': 'policyMappings',
    '2.5.29.35': 'authorityKeyIdentifier',
    '2.5.29.36': 'policyConstraints',
    '2.5.29.37': 'extKeyUsage',
    '2.5.29.46': 'freshestCRL',
    '2.5.29.54': 'inhibitAnyPolicy',
    '1.3.6.1.5.5.7.1.1': 'authorityInfoAccess',
    '1.3.6.1.5.5.7.1.11': 'subjectInfoAccess',
    '1.3.6.1.5.5.7.1.14': 'proxyCertInfo',
    '1.3.6.1.5.5.7.1.24': 'tlsfeature',
    '1.3.6.1.5.5.7.48.1.5': 'noCheck',
    '2.16.840.1.113730.1.1': 'nsCertType',
    '2.16.840.1.113730.1.2': 'nsBaseUrl',
    '2.16.840.1.113730.1.3': 'nsRevocationUrl',
    '2.16.840.1.113730.1.4': 'nsCaRevocationUrl',
    '2.16.840.1.113730.1.7': 'nsRenewalUrl',
    '2.16.840.1.113730.1.8': 'nsCaPolicyUrl',
    '2.16.840.1.113730.1.12': 'nsSslServerName',
    '2.16.840.1.113730.1.13': 'nsComment',
    // EKU purposes
    '2.5.29.37.0': 'anyExtendedKeyUsage',
    '1.3.6.1.5.5.7.3.1': 'serverAuth',
    '1.3.6.1.5.5.7.3.2': 'clientAuth',
    '1.3.6.1.5.5.7.3.3': 'codeSigning',
    '1.3.6.1.5.5.7.3.4': 'emailProtection',
    '1.3.6.1.5.5.7.3.8': 'timeStamping',
    '1.3.6.1.5.5.7.3.9': 'OCSPSigning',
    '1.3.6.1.5.5.7.3.17': 'ipsecIKE',
    '1.3.6.1.4.1.311.10.3.1': 'msCTLSign',
    '1.3.6.1.4.1.311.10.3.2': 'msTimeStamping',
    '1.3.6.1.4.1.311.10.3.3': 'msEFS',
    '1.3.6.1.4.1.311.10.3.4': 'msEFS(encrypted file system)',
    '1.3.6.1.4.1.311.2.1.21': 'msCodeInd',
    '1.3.6.1.4.1.311.2.1.22': 'msCodeCom',
    // Access methods / policy qualifiers
    '1.3.6.1.5.5.7.48.1': 'OCSP',
    '1.3.6.1.5.5.7.48.2': 'caIssuers',
    '1.3.6.1.5.5.7.48.3': 'ad_timestamping',
    '1.3.6.1.5.5.7.48.4': 'AD_DVCS',
    '1.3.6.1.5.5.7.48.5': 'caRepository',
    '1.3.6.1.5.5.7.2.1': 'CPS',
    '1.3.6.1.5.5.7.2.2': 'userNotice',
    '2.5.29.32.0': 'anyPolicy',
    // Proxy policy languages
    '1.3.6.1.5.5.7.21.1': 'id-ppl-inheritAll',
    '1.3.6.1.5.5.7.21.2': 'id-ppl-independent',
    // TLS feature IDs are not OIDs, listed separately.
  };

  const OID_RE = /^[0-2](?:\.(?:0|[1-9]\d*))+$/;

  function oidName(oid) {
    return OID_NAMES[oid] || oid;
  }

  function isOid(value) {
    return typeof value === 'string' && OID_RE.test(value.trim());
  }

  function toHex(bytes, sep = ':') {
    return Array.from(bytes, (b) => b.toString(16).toUpperCase().padStart(2, '0')).join(sep);
  }

  function bytesToAscii(bytes) {
    let out = '';
    for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
    return out;
  }

  class DerError extends Error {}

  function decodeOidContent(content) {
    if (!content || content.length === 0) throw new DerError('empty OBJECT IDENTIFIER');
    const arcs = [];
    let value = 0n;
    let inArc = false;
    for (let i = 0; i < content.length; i++) {
      const b = content[i];
      if (!inArc && b === 0x80) throw new DerError('non-minimal subidentifier in OID');
      value = (value << 7n) | BigInt(b & 0x7f);
      if (value > 0xffffffffffffffffn) throw new DerError('OID arc too large');
      if (b & 0x80) {
        inArc = true;
        continue;
      }
      arcs.push(value);
      value = 0n;
      inArc = false;
    }
    if (inArc) throw new DerError('truncated OID subidentifier');
    if (arcs.length === 0) throw new DerError('empty OID');
    const first = arcs.shift();
    let a0;
    let a1;
    if (first < 40n) {
      a0 = 0n;
      a1 = first;
    } else if (first < 80n) {
      a0 = 1n;
      a1 = first - 40n;
    } else {
      a0 = 2n;
      a1 = first - 80n;
    }
    return [a0.toString(), a1.toString(), ...arcs.map((a) => a.toString())].join('.');
  }

  function decodeIntegerContent(content) {
    if (content.length === 0) throw new DerError('empty INTEGER');
    if (content.length > 1) {
      const first = content[0];
      const second = content[1];
      if ((first === 0x00 && (second & 0x80) === 0) || (first === 0xff && (second & 0x80) !== 0)) {
        throw new DerError('non-minimal INTEGER encoding');
      }
    }
    let value = BigInt(0);
    for (let i = 0; i < content.length; i++) value = (value << 8n) | BigInt(content[i]);
    if (content[0] & 0x80) value -= 1n << BigInt(content.length * 8);
    let magnitude = value;
    if (value < 0n) {
      magnitude = (1n << BigInt(content.length * 8)) + value;
    }
    return {
      value,
      magnitude,
      negative: value < 0n,
      octets: content.slice(),
      hex: toHex(content.badBytes ? [] : content, ''),
    };
  }

  function decodeBitStringContent(content, canonicalNamed = false) {
    if (!content || content.length === 0) throw new DerError('empty BIT STRING');
    const unused = content[0];
    if (unused > 7) throw new DerError(`invalid BIT STRING unused-bits octet (${unused})`);
    const data = content.subarray(1);
    if (data.length === 0 && unused !== 0) throw new DerError('BIT STRING has unused bits but no data');
    if (data.length > 0 && unused > 0) {
      const mask = (1 << unused) - 1;
      if ((data[data.length - 1] & mask) !== 0) throw new DerError('BIT STRING named unused bits are not zero');
    }
    const bitLength = data.length * 8 - unused;
    const bit = (index) => {
      if (index < 0 || index >= bitLength) return false;
      return (data[Math.floor(index / 8)] & (0x80 >> index % 8)) !== 0;
    };
    if (canonicalNamed) {
      let lastSet = -1;
      for (let i = 0; i < bitLength; i++) if (bit(i)) lastSet = i;
      if (lastSet < bitLength - 1) throw new DerError('named BIT STRING has trailing zero bits (DER requires them omitted)');
    }
    return { unused, data, bitLength, bit };
  }

  function decodeStringContent(node) {
    if (node.cls !== 0) throw new DerError('expected universal string type');
    const c = node.content;
    switch (node.tag) {
      case 12: // UTF8String
        try {
          return new TextDecoder('utf-8', { fatal: true }).decode(c);
        } catch (_) {
          throw new DerError('invalid UTF-8 in UTF8String');
        }
      case 18: // NumericString
      case 19: // PrintableString
      case 20: // TeletexString/T61 (approx, latin1)
      case 22: // IA5String
      case 26: // VisibleString
        {
          let out = '';
          for (let i = 0; i < c.length; i++) {
            if (node.tag === 22 && c[i] > 0x7f) throw new DerError('non-ASCII octet in IA5String');
            out += String.fromCharCode(c[i]);
          }
          return out;
        }
      case 28: // UniversalString
        {
          let out = '';
          if (c.length % 4 !== 0) throw new DerError('invalid UniversalString length');
          for (let i = 0; i < c.length; i += 4) {
            const cp = ((c[i] << 24) | (c[i + 1] << 16) | (c[i + 2] << 8) | c[i + 3]) >>> 0;
            out += String.fromCodePoint(cp);
          }
          return out;
        }
      case 30: // BMPString
        {
          let out = '';
          if (c.length % 2 !== 0) throw new DerError('invalid BMPString length');
          for (let i = 0; i < c.length; i += 2) out += String.fromCharCode((c[i] << 8) | c[i + 1]);
          return out;
        }
      default:
        throw new DerError(`unsupported string tag ${node.tag}`);
    }
  }

  function isStringNode(node) {
    return node && node.cls === 0 && [12, 18, 19, 20, 22, 26, 28, 30].includes(node.tag);
  }

  function parseDer(bytes) {
    if (!(bytes instanceof Uint8Array)) throw new DerError('parseDer expects Uint8Array');
    if (bytes.length === 0) throw new DerError('empty DER input');
    if (bytes.length > MAX_INPUT_BYTES) throw new DerError('DER input exceeds 1 MiB limit');
    const state = { nodes: 0 };
    function readNode(offset, depth, limit) {
      if (depth > MAX_DER_DEPTH) throw new DerError('DER nesting exceeds depth limit');
      if (++state.nodes > MAX_TLV_NODES) throw new DerError('DER TLV count exceeds limit');
      let pos = offset;
      if (pos >= limit) throw new DerError('truncated TLV at end of input');
      const first = bytes[pos++];
      const cls = first >> 6;
      const constructed = (first & 0x20) !== 0;
      let tag = first & 0x1f;
      if (tag === 0x1f) {
        tag = 0;
        let count = 0;
        let firstHigh = true;
        for (;;) {
          if (pos >= limit) throw new DerError('truncated high-tag-number form');
          const b = bytes[pos++];
          if (firstHigh && b === 0x80) throw new DerError('non-minimal high-tag-number form');
          firstHigh = false;
          if (tag > 0x1fffffff) throw new DerError('tag number too large');
          tag = (tag << 7) | (b & 0x7f);
          if (++count > 5) throw new DerError('high-tag-number form too long');
          if ((b & 0x80) === 0) break;
        }
      }
      if (cls === 0 && (tag === 16 || tag === 17) && !constructed) throw new DerError('SEQUENCE/SET must be constructed');
      if (pos >= limit) throw new DerError('missing length octet');
      const lb = bytes[pos++];
      let length;
      if (lb < 0x80) {
        length = lb;
      } else if (lb === 0x80) {
        throw new DerError('indefinite length is not valid DER');
      } else {
        const n = lb & 0x7f;
        if (n > 4) throw new DerError('length encoding too long');
        if (pos + n > limit) throw new DerError('truncated length octets');
        if (bytes[pos] === 0x00) throw new DerError('non-minimal length encoding (leading zero)');
        length = 0;
        for (let i = 0; i < n; i++) length = length * 256 + bytes[pos++];
        if (length < 128) throw new DerError('non-minimal length encoding (long form for <128)');
      }
      const contentStart = pos;
      const contentEnd = pos + length;
      if (contentEnd > limit) throw new DerError('TLV length exceeds available input');
      const node = {
        cls,
        constructed,
        tag,
        start: offset,
        contentStart,
        contentEnd,
        end: contentEnd,
        raw: bytes.subarray(offset, contentEnd),
        content: null,
        children: null,
      };
      if (constructed) {
        const children = [];
        let p = contentStart;
        while (p < contentEnd) {
          const child = readNode(p, depth + 1, contentEnd);
          children.push(child);
          p = child.end;
        }
        if (p !== contentEnd) throw new DerError('constructed value has trailing bytes');
        node.children = children;
      } else {
        node.content = bytes.subarray(contentStart, contentEnd);
      }
      return node;
    }
    const top = readNode(0, 0, bytes.length);
    if (top.end !== bytes.length) throw new DerError('trailing data after DER value');
    return top;
  }

  function expectNode(node, cls, tag, constructed, label) {
    if (!node) throw new DerError(`missing ${label}`);
    if (node.cls !== cls || node.tag !== tag || (constructed !== undefined && node.constructed !== constructed)) {
      throw new DerError(`expected ${label} (class ${cls}, tag ${tag}), got class ${node.cls}, tag ${node.tag}`);
    }
    return node;
  }

  function parseOidNode(node, label = 'OID') {
    expectNode(node, 0, 6, false, label);
    return decodeOidContent(node.content);
  }

  function parseSeq(node, label = 'SEQUENCE') {
    expectNode(node, 0, 16, true, label);
    return node.children;
  }

  function parseBooleanNode(node) {
    expectNode(node, 0, 1, false, 'BOOLEAN');
    if (node.content.length !== 1) throw new DerError('BOOLEAN must be one octet');
    if (node.content[0] === 0x00) return false;
    if (node.content[0] === 0xff) return true;
    throw new DerError('DER BOOLEAN true must be 0xFF');
  }

  function parseIntegerNode(node) {
    expectNode(node, 0, 2, false, 'INTEGER');
    return decodeIntegerContent(node.content);
  }

  function parseOctetString(node) {
    expectNode(node, 0, 4, false, 'OCTET STRING');
    return node.content;
  }

  function parseBitStringNode(node, canonicalNamed = false) {
    expectNode(node, 0, 3, false, 'BIT STRING');
    return decodeBitStringContent(node.content, canonicalNamed);
  }

  function parseTimeNode(node) {
    expectNode(node, 0, node.tag, false, 'Time');
    if (node.tag !== 23 && node.tag !== 24) throw new DerError('Time must be UTCTime (23) or GeneralizedTime (24)');
    const text = bytesToAscii(node.content);
    let m;
    let year;
    let month;
    let day;
    let hour;
    let minute;
    let second;
    if (node.tag === 23) {
      m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text);
      if (!m) throw new DerError(`UTCTime must be YYMMDDHHMMSSZ, got ${JSON.stringify(text)}`);
      year = Number(m[1]);
      year = year >= 50 ? 1900 + year : 2000 + year;
      [, , month, day, hour, minute, second] = m;
    } else {
      m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text);
      if (!m) throw new DerError(`GeneralizedTime must be YYYYMMDDHHMMSSZ, got ${JSON.stringify(text)}`);
      year = Number(m[1]);
      [, , month, day, hour, minute, second] = m;
    }
    month = Number(month);
    day = Number(day);
    hour = Number(hour);
    minute = Number(minute);
    second = Number(second);
    if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
      throw new DerError(`invalid calendar time ${JSON.stringify(text)}`);
    }
    const millis = Date.UTC(year, month - 1, day, hour, minute, second);
    if (Number.isNaN(millis)) throw new DerError(`invalid time ${JSON.stringify(text)}`);
    const d = new Date(millis);
    if (d.getUTCFullYear() !== year || d.getUTCMonth() !== month - 1 || d.getUTCDate() !== day) {
      throw new DerError(`non-existent calendar date ${JSON.stringify(text)}`);
    }
    return {
      tag: node.tag,
      kind: node.tag === 23 ? 'UTCTime' : 'GeneralizedTime',
      text,
      year,
      date: d,
      iso: d.toISOString(),
    };
  }

  function displayTextOfNode(node) {
    if (isStringNode(node)) return decodeStringContent(node);
    if (node.cls === 0 && node.tag === 6) return oidName(decodeOidContent(node.content));
    if (node.cls === 0 && node.tag === 2) return parseIntegerNode(node).value.toString();
    if (node.cls === 0 && node.tag === 1) return parseBooleanNode(node) ? 'TRUE' : 'FALSE';
    if (node.cls === 0 && node.tag === 5) return 'NULL';
    if (node.cls === 0 && node.tag === 3) {
      const bs = decodeBitStringContent(node.content);
      return 'BIT STRING(' + bs.bitLength + ' bits)';
    }
    if (node.constructed) return '{' + node.children.map(displayTextOfNode).join(', ') + '}';
    if (node.content && node.content.length <= 16) return toHex(node.content);
    return `<tag ${node.cls}:${node.tag}, ${node.end - node.start} bytes>`;
  }

  function parseName(node) {
    expectNode(node, 0, 16, true, 'Name');
    const attrs = [];
    const rdns = [];
    for (const rdnNode of node.children) {
      expectNode(rdnNode, 0, 17, true, 'RelativeDistinguishedName SET');
      if (rdnNode.children.length === 0) throw new DerError('empty RDN SET');
      const rdn = [];
      for (const atvNode of rdnNode.children) {
        const atv = parseSeq(atvNode, 'AttributeTypeAndValue');
        if (atv.length !== 2) throw new DerError('AttributeTypeAndValue must have 2 fields');
        const oid = parseOidNode(atv[0], 'attribute type OID');
        let value;
        if (isStringNode(atv[1])) value = decodeStringContent(atv[1]);
        else value = displayTextOfNode(atv[1]);
        const attr = { oid, name: oidName(oid), value, raw: atvNode.raw };
        rdn.push(attr);
        attrs.push(attr);
      }
      rdns.push(rdn);
    }
    const text = rdns.map((rdn) => rdn.map((a) => `${a.name}=${a.value}`).join('+')).join(', ');
    return { attrs, rdns, text, empty: attrs.length === 0, raw: node.raw };
  }

  function parseAlgorithm(node) {
    const fields = parseSeq(node, 'AlgorithmIdentifier');
    if (fields.length < 1 || fields.length > 2) throw new DerError('AlgorithmIdentifier must have 1 or 2 fields');
    const oid = parseOidNode(fields[0], 'algorithm OID');
    return {
      oid,
      name: oidName(oid),
      params: fields[1] || null,
      paramsRaw: fields[1] ? fields[1].raw : null,
      raw: node.raw,
    };
  }

  function bitLengthOfUnsigned(bytes) {
    let i = 0;
    while (i < bytes.length && bytes[i] === 0) i++;
    if (i === bytes.length) return 0;
    return (bytes.length - i - 1) * 8 + (32 - Math.clz32(bytes[i]));
  }

  function parseCurveName(alg) {
    if (!alg.params) return null;
    if (alg.params.cls === 0 && alg.params.tag === 6) {
      const oid = decodeOidContent(alg.params.content);
      return { oid, name: oidName(oid) };
    }
    return { oid: null, name: 'explicit/other parameters' };
  }

  function parseSpki(node) {
    const fields = parseSeq(node, 'SubjectPublicKeyInfo');
    if (fields.length !== 2) throw new DerError('SubjectPublicKeyInfo must have 2 fields');
    const alg = parseAlgorithm(fields[0]);
    const bs = parseBitStringNode(fields[1], false);
    const keyBytes = bs.data;
    const info = { alg, keyBytes, details: '' };
    if (alg.oid === '1.2.840.113549.1.1.1' || alg.oid === '1.2.840.113549.1.1.10') {
      try {
        const rsa = parseDer(keyBytes);
        const fields2 = parseSeq(rsa, 'RSAPublicKey');
        if (fields2.length !== 2) throw new DerError('RSAPublicKey must have 2 fields');
        const n = parseIntegerNode(fields2[0]);
        const e = parseIntegerNode(fields2[1]);
        if (n.negative || e.negative) throw new DerError('RSA modulus/exponent must be positive');
        info.details = `${bitLengthOfUnsigned(n.octets)}-bit RSA, exponent ${e.value.toString()}`;
        info.rsaBits = bitLengthOfUnsigned(n.octets);
        info.rsaExponent = e.value.toString();
      } catch (err) {
        info.details = `RSA key parameters could not be parsed: ${err.message}`;
        info.parseError = err.message;
      }
    } else if (alg.oid === '1.2.840.10045.2.1') {
      const curve = parseCurveName(alg);
      info.curve = curve;
      info.details = curve ? `EC, curve ${curve.name}` : 'EC, unknown curve';
    } else if (alg.oid === '1.3.101.112') {
      info.details = 'Ed25519 (32-byte public key)';
    } else if (alg.oid === '1.3.101.113') {
      info.details = 'Ed448 (57-byte public key)';
    } else if (alg.oid === '1.3.101.110') {
      info.details = 'X25519 key-agreement key (not a certificate-signing key)';
    } else if (alg.oid === '1.3.101.111') {
      info.details = 'X448 key-agreement key (not a certificate-signing key)';
    } else if (OID_NAMES[alg.oid] && /^(ML-DSA|SLH-DSA|ML-KEM)/.test(OID_NAMES[alg.oid])) {
      info.details = `${OID_NAMES[alg.oid]} public key (${keyBytes.length} bytes)`;
    } else {
      info.details = `unrecognised public key algorithm ${alg.oid} (${keyBytes.length}-byte public key)`;
    }
    return info;
  }

  // ---------------------------------------------------------------------------
  // GeneralName / extension value parsers
  // ---------------------------------------------------------------------------

  function parseOtherNameContent(node) {
    // GeneralName [0] IMPLICIT OtherName. Some encoders wrap a SEQUENCE.
    let fields = node.children || [];
    if (fields.length === 1 && fields[0].cls === 0 && fields[0].tag === 16) fields = fields[0].children;
    if (fields.length < 2) throw new DerError('OtherName must contain type-id OID and value [0]');
    const oid = parseOidNode(fields[0], 'OtherName type-id OID');
    let valueNode = fields[1];
    if (valueNode.cls === 2 && valueNode.tag === 0 && valueNode.constructed && valueNode.children && valueNode.children.length === 1) {
      valueNode = valueNode.children[0];
    }
    return { type: 'otherName', oid, oidName: oidName(oid), valueNode, valueText: displayTextOfNode(valueNode) };
  }

  function parseGeneralName(node) {
    if (!node || node.cls !== 2 || node.tag < 0 || node.tag > 9) {
      throw new DerError('GeneralName must be a context-specific tag 0..9');
    }
    switch (node.tag) {
      case 0:
        return parseOtherNameContent(node);
      case 1:
        return { type: 'rfc822Name', value: decodeStringContent({ cls: 0, tag: 22, content: node.content }) };
      case 2:
        return { type: 'dNSName', value: decodeStringContent({ cls: 0, tag: 22, content: node.content }) };
      case 3:
        return { type: 'x400Address', value: toHex(node.raw) };
      case 4: {
        let nameNode = node;
        if (node.children && node.children.length === 1 && node.children[0].cls === 0 && node.children[0].tag === 16) {
          nameNode = node.children[0];
        } else if (node.constructed) {
          // Build a synthetic sequence from the explicit content.
          nameNode = { cls: 0, tag: 16, constructed: true, children: node.children, raw: node.raw };
        }
        return { type: 'directoryName', value: parseName(nameNode).text };
      }
      case 5:
        return { type: 'ediPartyName', value: toHex(node.raw) };
      case 6:
        return { type: 'uniformResourceIdentifier', value: decodeStringContent({ cls: 0, tag: 22, content: node.content }) };
      case 7:
        return { type: 'iPAddress', value: node.content.slice(), hex: toHex(node.content) };
      case 8:
        return { type: 'registeredID', value: decodeOidContent(node.content) };
      default:
        return { type: `context[${node.tag}]`, value: toHex(node.raw) };
    }
  }

  function parseGeneralNames(node, label = 'GeneralNames') {
    const fields = parseSeq(node, label);
    if (fields.length === 0) throw new DerError(`${label} must contain at least one GeneralName`);
    return fields.map(parseGeneralName);
  }

  function parseAccessInfo(node) {
    const fields = parseSeq(node, 'AccessInfo');
    if (fields.length === 0) throw new DerError('AccessInfo must contain at least one AccessDescription');
    return fields.map((adNode, i) => {
      const ad = parseSeq(adNode, 'AccessDescription');
      if (ad.length !== 2) throw new DerError(`AccessDescription[${i}] must have 2 fields`);
      const method = parseOidNode(ad[0], 'accessMethod OID');
      const location = parseGeneralName(ad[1]);
      return { method, methodName: oidName(method), location };
    });
  }

  function parseDistributionPointNameContent(node) {
    // node is context [0] DistributionPointName.
    let dpn = node;
    if (node.children && node.children.length === 1 && node.children[0].cls === 2) dpn = node.children[0];
    if (dpn.cls === 2 && dpn.tag === 0 && dpn.constructed) {
      // fullName [0] GeneralNames (IMPLICIT usually; sometimes explicit wrapper)
      let names = dpn.children || [];
      if (names.length === 1 && names[0].cls === 0 && names[0].tag === 16) names = names[0].children;
      return { kind: 'fullName', names: names.map(parseGeneralName) };
    }
    if (dpn.cls === 2 && dpn.tag === 1 && dpn.constructed) {
      // nameRelativeToCRLIssuer [1] RelativeDistinguishedName; one RDN SET
      let children = dpn.children || [];
      if (children.length === 1 && children[0].cls === 0 && children[0].tag === 17) children = children[0].children;
      const rdns = children.map((atvNode) => {
        const atv = parseSeq(atvNode, 'AttributeTypeAndValue');
        const oid = parseOidNode(atv[0]);
        const value = isStringNode(atv[1]) ? decodeStringContent(atv[1]) : displayTextOfNode(atv[1]);
        return `${oidName(oid)}=${value}`;
      });
      return { kind: 'relativeName', value: rdns.join(', ') };
    }
    // Fallback: treat node's content as GeneralNames TLVs.
    if (node.children) {
      return { kind: 'fullName', names: node.children.map(parseGeneralName) };
    }
    throw new DerError('unrecognised DistributionPointName encoding');
  }

  function parseReasonFlagsBits(bitString) {
    const names = ['unused', 'keyCompromise', 'CACompromise', 'affiliationChanged', 'superseded', 'cessationOfOperation', 'certificateHold', 'privilegeWithdrawn', 'AACompromise'];
    const reasons = [];
    for (let i = 0; i < names.length; i++) {
      if (bitString.bit(i)) reasons.push(names[i]);
    }
    for (let i = names.length; i < bitString.bitLength; i++) {
      if (bitString.bit(i)) reasons.push(`bit${i}`);
    }
    return reasons;
  }

  function parseDistributionPoint(node) {
    const fields = parseSeq(node, 'DistributionPoint');
    const dp = { distributionPoint: null, reasons: null, reasonsRaw: null, cRLIssuer: null };
    for (const field of fields) {
      if (field.cls !== 2) throw new DerError('DistributionPoint fields must be context-specific');
      if (field.tag === 0) {
        dp.distributionPoint = parseDistributionPointNameContent(field);
      } else if (field.tag === 1) {
        if (field.constructed) {
          // IMPLICIT BIT STRING should be primitive; support both.
          if (field.children && field.children.length === 1 && field.children[0].cls === 0 && field.children[0].tag === 3) {
            dp.reasonsRaw = decodeBitStringContent(field.children[0].content, true);
          } else throw new DerError('DistributionPoint reasons must be a BIT STRING');
        } else {
          dp.reasonsRaw = decodeBitStringContent(field.content, true);
        }
        dp.reasons = parseReasonFlagsBits(dp.reasonsRaw);
      } else if (field.tag === 2) {
        let names = field.children || [];
        if (names.length === 1 && names[0].cls === 0 && names[0].tag === 16) names = names[0].children;
        dp.cRLIssuer = names.map(parseGeneralName);
      } else {
        throw new DerError(`unexpected DistributionPoint field [${field.tag}]`);
      }
    }
    return dp;
  }

  function parseCrlDistributionPoints(node, label = 'CRLDistributionPoints') {
    const fields = parseSeq(node, label);
    if (fields.length === 0) throw new DerError(`${label} must contain at least one DistributionPoint`);
    return fields.map(parseDistributionPoint);
  }

  function parsePolicyQualifier(node) {
    const fields = parseSeq(node, 'PolicyQualifierInfo');
    if (fields.length !== 2) throw new DerError('PolicyQualifierInfo must have 2 fields');
    const oid = parseOidNode(fields[0], 'policyQualifierId OID');
    const q = { oid, name: oidName(oid) };
    if (oid === '1.3.6.1.5.5.7.2.1') {
      expectNode(fields[1], 0, 22, false, 'CPSuri IA5String');
      q.cps = decodeStringContent(fields[1]);
    } else if (oid === '1.3.6.1.5.5.7.2.2') {
      const un = parseSeq(fields[1], 'UserNotice');
      q.userNotice = {};
      for (const field of un) {
        if (field.cls === 0 && field.tag === 16) {
          const nr = parseSeq(field, 'NoticeReference');
          if (nr.length !== 2) throw new DerError('NoticeReference must have organization and noticeNumbers');
          if (!isStringNode(nr[0])) throw new DerError('noticeRef.organization must be DisplayText');
          const nums = parseSeq(nr[1], 'noticeNumbers');
          q.userNotice.noticeRef = {
            organization: decodeStringContent(nr[0]),
            organizationTag: nr[0].tag,
            noticeNumbers: nums.map((n) => parseIntegerNode(n).value.toString()),
          };
        } else if (isStringNode(field)) {
          q.userNotice.explicitText = decodeStringContent(field);
          q.userNotice.explicitTextTag = field.tag;
        } else {
          throw new DerError('unexpected UserNotice field');
        }
      }
    } else {
      q.raw = fields[1].raw;
    }
    return q;
  }

  function parseCertificatePolicies(node) {
    const fields = parseSeq(node, 'certificatePolicies');
    if (fields.length === 0) throw new DerError('certificatePolicies must contain at least one policy');
    return fields.map((piNode, i) => {
      const pi = parseSeq(piNode, 'PolicyInformation');
      if (pi.length < 1 || pi.length > 2) throw new DerError(`PolicyInformation[${i}] must have 1 or 2 fields`);
      const oid = parseOidNode(pi[0], 'policyIdentifier OID');
      const qualifiers = pi[1] ? parseSeq(pi[1], 'policyQualifiers').map(parsePolicyQualifier) : [];
      return { oid, name: oidName(oid), qualifiers };
    });
  }

  function parsePolicyConstraints(node) {
    const fields = parseSeq(node, 'PolicyConstraints');
    if (fields.length === 0) throw new DerError('PolicyConstraints sequence is empty');
    const result = {};
    for (const f of fields) {
      if (f.cls !== 2 || f.constructed) throw new DerError('PolicyConstraints fields must be IMPLICIT INTEGERs');
      const value = decodeIntegerContent(f.content).value;
      if (f.tag === 0) result.requireExplicitPolicy = value.toString();
      else if (f.tag === 1) result.inhibitPolicyMapping = value.toString();
      else throw new DerError(`unexpected PolicyConstraints field [${f.tag}]`);
    }
    return result;
  }

  function parsePolicyMappings(node) {
    const fields = parseSeq(node, 'PolicyMappings');
    if (fields.length === 0) throw new DerError('PolicyMappings must contain at least one mapping');
    return fields.map((mNode) => {
      const m = parseSeq(mNode, 'PolicyMapping');
      if (m.length !== 2) throw new DerError('PolicyMapping must have 2 OIDs');
      return { issuerDomainPolicy: parseOidNode(m[0]), subjectDomainPolicy: parseOidNode(m[1]) };
    });
  }

  function parseNameConstraints(node) {
    const fields = parseSeq(node, 'NameConstraints');
    if (fields.length === 0) throw new DerError('NameConstraints sequence is empty');
    const out = { permitted: null, excluded: null };
    for (const f of fields) {
      if (f.cls !== 2 || !f.constructed) throw new DerError('NameConstraints fields must be constructed context tags');
      let subtrees = f.children || [];
      // Normal DER uses IMPLICIT tagging, so children are GeneralSubtree SEQUENCEs directly.
      // Tolerate one redundant explicit SEQUENCE wrapper, but never unwrap a single GeneralSubtree.
      if (subtrees.length === 1 && subtrees[0].cls === 0 && subtrees[0].tag === 16 &&
          subtrees[0].children && subtrees[0].children.length > 0 &&
          subtrees[0].children[0].cls === 0 && subtrees[0].children[0].tag === 16 && subtrees[0].children[0].constructed) {
        subtrees = subtrees[0].children;
      }
      const parsed = subtrees.map((stNode) => {
        const st = parseSeq(stNode, 'GeneralSubtree');
        if (st.length < 1) throw new DerError('empty GeneralSubtree');
        const base = parseGeneralName(st[0]);
        const extra = [];
        for (let i = 1; i < st.length; i++) {
          const e = st[i];
          if (e.cls === 2 && (e.tag === 0 || e.tag === 1) && !e.constructed) {
            extra.push({ tag: e.tag, value: decodeIntegerContent(e.content).value.toString() });
          } else {
            throw new DerError('unexpected GeneralSubtree field');
          }
        }
        return { base, minimum: extra.find((x) => x.tag === 0) || null, maximum: extra.find((x) => x.tag === 1) || null };
      });
      if (f.tag === 0) out.permitted = parsed;
      else if (f.tag === 1) out.excluded = parsed;
      else throw new DerError(`unexpected NameConstraints field [${f.tag}]`);
    }
    return out;
  }

  function parseAuthorityKeyIdentifier(node) {
    const fields = parseSeq(node, 'AuthorityKeyIdentifier');
    const out = { keyIdentifier: null, authorityCertIssuer: null, authorityCertSerialNumber: null };
    for (const f of fields) {
      if (f.cls !== 2) throw new DerError('AKI fields must be context-specific');
      if (f.tag === 0) {
        if (f.constructed) throw new DerError('AKI keyIdentifier must be primitive OCTET STRING');
        out.keyIdentifier = f.content.slice();
      } else if (f.tag === 1) {
        let names = f.children || [];
        if (names.length === 1 && names[0].cls === 0 && names[0].tag === 16) names = names[0].children;
        out.authorityCertIssuer = names.map(parseGeneralName);
      } else if (f.tag === 2) {
        if (f.constructed) throw new DerError('AKI authorityCertSerialNumber must be primitive INTEGER');
        out.authorityCertSerialNumber = decodeIntegerContent(f.content);
      } else {
        throw new DerError(`unexpected AKI field [${f.tag}]`);
      }
    }
    return out;
  }

  function parseBasicConstraints(node) {
    const fields = parseSeq(node, 'BasicConstraints');
    if (fields.length > 2) throw new DerError('BasicConstraints has too many fields');
    let cA = false;
    let pathLen = null;
    let index = 0;
    if (fields.length > 0 && fields[0].cls === 0 && fields[0].tag === 1) {
      cA = parseBooleanNode(fields[0]);
      index = 1;
    }
    if (index < fields.length) {
      const integer = parseIntegerNode(fields[index]);
      if (integer.negative) throw new DerError('pathLenConstraint is negative');
      pathLen = integer.value;
    }
    return { cA, pathLen };
  }

  const KEY_USAGE_NAMES = [
    'digitalSignature',
    'nonRepudiation',
    'keyEncipherment',
    'dataEncipherment',
    'keyAgreement',
    'keyCertSign',
    'cRLSign',
    'encipherOnly',
    'decipherOnly',
  ];

  function parseKeyUsage(node) {
    const bs = parseBitStringNode(node, true);
    const usages = [];
    for (let i = 0; i < bs.bitLength; i++) {
      if (bs.bit(i)) usages.push(KEY_USAGE_NAMES[i] || `bit${i}`);
    }
    return { usages, bitLength: bs.bitLength };
  }

  function parseExtendedKeyUsage(node) {
    const fields = parseSeq(node, 'ExtKeyUsageSyntax');
    if (fields.length === 0) throw new DerError('ExtKeyUsageSyntax is empty');
    return fields.map((f) => {
      const oid = parseOidNode(f, 'KeyPurposeId OID');
      return { oid, name: oidName(oid) };
    });
  }

  function parseCertificateIssuer(node) {
    return parseGeneralNames(node, 'CertificateIssuer');
  }

  function parseAuthorityInfoAccess(node) {
    return parseAccessInfo(node);
  }

  function parseTlsFeature(node) {
    const fields = parseSeq(node, 'TLSFeature');
    if (fields.length === 0) throw new DerError('TLSFeature is empty');
    return fields.map((f) => parseIntegerNode(f).value.toString());
  }

  function parseProxyCertInfo(node) {
    const fields = parseSeq(node, 'ProxyCertInfo');
    if (fields.length < 1 || fields.length > 2) throw new DerError('ProxyCertInfo must have 1 or 2 fields');
    let index = 0;
    let pathLen = null;
    if (fields[0].cls === 0 && fields[0].tag === 2) {
      const i = parseIntegerNode(fields[0]);
      if (i.negative) throw new DerError('pCPathLenConstraint is negative');
      pathLen = i.value.toString();
      index = 1;
    }
    if (index >= fields.length) throw new DerError('ProxyCertInfo missing proxyPolicy');
    const policyFields = parseSeq(fields[index], 'ProxyPolicy');
    if (policyFields.length < 1 || policyFields.length > 2) throw new DerError('ProxyPolicy must have 1 or 2 fields');
    const language = parseOidNode(policyFields[0], 'policyLanguage OID');
    let policy = null;
    if (policyFields[1]) {
      expectNode(policyFields[1], 0, 4, false, 'proxyPolicy policy OCTET STRING');
      policy = policyFields[1].content.slice();
    }
    return { pathLen, language, languageName: oidName(language), policy };
  }

  // ---------------------------------------------------------------------------
  // Report helpers
  // ---------------------------------------------------------------------------

  function createReport(kind, title) {
    return {
      kind,
      title,
      findings: [],
      overview: [],
      limitations: [],
      coverage: [],
      summary: { pass: 0, warn: 0, fail: 0, info: 0 },
    };
  }

  function addFinding(report, severity, code, title, detail, opts = {}) {
    report.findings.push({
      severity,
      code,
      title,
      detail: detail || '',
      rfc: opts.rfc || '',
      remediation: opts.remediation || '',
      location: opts.location || '',
    });
  }

  function addOverview(report, label, value) {
    report.overview.push({ label, value: value === undefined || value === null ? '' : String(value) });
  }

  function finalizeReport(report) {
    report.summary = { pass: 0, warn: 0, fail: 0, info: 0 };
    for (const f of report.findings) {
      if (Object.prototype.hasOwnProperty.call(report.summary, f.severity)) report.summary[f.severity]++;
    }
    return report;
  }

  // ---------------------------------------------------------------------------
  // Input decoding
  // ---------------------------------------------------------------------------

  function base64ToBytes(b64) {
    const clean = b64.replace(/\s+/g, '');
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 !== 0) {
      throw new DerError('invalid base64 in PEM block');
    }
    let binary;
    if (typeof atob === 'function') {
      binary = atob(clean);
    } else if (typeof Buffer !== 'undefined') {
      binary = Buffer.from(clean, 'base64').toString('binary');
    } else {
      throw new DerError('no base64 decoder available');
    }
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  }

  function parsePemOrDer(input) {
    let bytes;
    let text = null;
    if (typeof input === 'string') {
      text = input;
      bytes = new TextEncoder().encode(input);
    } else if (input instanceof Uint8Array) {
      bytes = input;
      if (bytes.length === 0) throw new DerError('empty input');
      if (bytes.length > MAX_INPUT_BYTES) throw new DerError('input exceeds 1 MiB limit');
      const prefix = bytesToAscii(bytes.subarray(0, Math.min(bytes.length, 128)));
      if (/^\s*-----BEGIN /.test(prefix)) text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    } else if (input instanceof ArrayBuffer) {
      bytes = new Uint8Array(input);
      if (bytes.length > MAX_INPUT_BYTES) throw new DerError('input exceeds 1 MiB limit');
    } else {
      throw new DerError('unsupported input type');
    }
    if (text !== null) {
      const blocks = [];
      const re = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
      let m;
      while ((m = re.exec(text)) !== null) {
        blocks.push({ type: m[1].trim(), der: base64ToBytes(m[2]) });
      }
      if (blocks.length === 0) throw new DerError('text does not contain a PEM block');
      const certs = blocks.filter((b) => b.type === 'CERTIFICATE' || b.type === 'X509 CERTIFICATE' || b.type === 'TRUSTED CERTIFICATE');
      const crls = blocks.filter((b) => b.type === 'X509 CRL' || b.type === 'CRL');
      const csrs = blocks.filter((b) => b.type === 'CERTIFICATE REQUEST' || b.type === 'NEW CERTIFICATE REQUEST');
      if (certs.length === 0 && crls.length === 0 && csrs.length === 0) throw new DerError(`unsupported PEM block type: ${blocks[0].type}`);
      const kinds = [certs.length > 0, crls.length > 0, csrs.length > 0].filter(Boolean).length;
      if (kinds > 1) throw new DerError('input contains more than one PEM block kind (certificate, CRL, CSR); check one at a time');
      if (certs.length) {
        if (certs.length > 1) return { format: 'pem', kind: 'certificate', der: certs[0].der, blocks, extraCertificates: certs.length - 1 };
        return { format: 'pem', kind: 'certificate', der: certs[0].der, blocks };
      }
      if (crls.length) {
        if (crls.length > 1) return { format: 'pem', kind: 'crl', der: crls[0].der, blocks, extraCrls: crls.length - 1 };
        return { format: 'pem', kind: 'crl', der: crls[0].der, blocks };
      }
      if (csrs.length > 1) return { format: 'pem', kind: 'csr', der: csrs[0].der, blocks, extraCsrs: csrs.length - 1 };
      return { format: 'pem', kind: 'csr', der: csrs[0].der, blocks };
    }
    if (bytes instanceof ArrayBuffer) bytes = new Uint8Array(bytes);
    if (bytes.length > MAX_INPUT_BYTES) throw new DerError('input exceeds 1 MiB limit');
    if (bytes.length > 0 && bytes[0] !== 0x30) throw new DerError('DER input must start with a SEQUENCE (0x30)');
    return { format: 'der', kind: null, der: bytes, blocks: [] };
  }

  // ---------------------------------------------------------------------------
  // Certificate parsing and checks
  // ---------------------------------------------------------------------------

  function parseCertificateDer(der) {
    const top = parseDer(der);
    const outer = parseSeq(top, 'Certificate');
    if (outer.length !== 3) throw new DerError('Certificate must have 3 fields (tbsCertificate, signatureAlgorithm, signatureValue)');
    const tbsNode = outer[0];
    const tbs = parseSeq(tbsNode, 'TBSCertificate');
    let index = 0;
    let version = 0;
    let versionExplicit = false;
    if (tbs[index] && tbs[index].cls === 2 && tbs[index].tag === 0) {
      if (!tbs[index].constructed) throw new DerError('version [0] must be EXPLICIT constructed');
      const v = tbs[index].children || [];
      if (v.length !== 1) throw new DerError('version wrapper must have one INTEGER');
      const iv = parseIntegerNode(v[0]);
      if (iv.value < 0n || iv.value > 2n) throw new DerError(`invalid certificate version ${iv.value}`);
      version = Number(iv.value);
      versionExplicit = true;
      index++;
    }
    if (tbs.length - index < 6) throw new DerError('TBSCertificate has too few fields');
    const serial = parseIntegerNode(tbs[index++]);
    const sig = parseAlgorithm(tbs[index++]);
    const issuer = parseName(tbs[index++]);
    const validityFields = parseSeq(tbs[index++], 'Validity');
    if (validityFields.length !== 2) throw new DerError('Validity must have notBefore and notAfter');
    const notBefore = parseTimeNode(validityFields[0]);
    const notAfter = parseTimeNode(validityFields[1]);
    const subject = parseName(tbs[index++]);
    const spki = parseSpki(tbs[index++]);
    let issuerUniqueID = null;
    let subjectUniqueID = null;
    let extensionsNode = null;
    while (index < tbs.length) {
      const f = tbs[index++];
      if (f.cls !== 2) throw new DerError('unexpected non-context field in TBSCertificate');
      if (f.tag === 1) issuerUniqueID = f;
      else if (f.tag === 2) subjectUniqueID = f;
      else if (f.tag === 3) extensionsNode = f;
      else throw new DerError(`unexpected TBSCertificate field [${f.tag}]`);
    }
    let extensions = [];
    if (extensionsNode) {
      if (!extensionsNode.constructed || !extensionsNode.children || extensionsNode.children.length !== 1) {
        throw new DerError('extensions [3] must be an EXPLICIT wrapper around Extensions');
      }
      const extSeq = parseSeq(extensionsNode.children[0], 'Extensions');
      if (extSeq.length === 0) throw new DerError('Extensions must contain at least one Extension');
      extensions = extSeq.map(parseExtension);
    }
    const outerSig = parseAlgorithm(outer[1]);
    const sigValue = parseBitStringNode(outer[2], false);
    return {
      top,
      tbsNode,
      version,
      versionExplicit,
      serial,
      sig,
      issuer,
      validity: { notBefore, notAfter },
      subject,
      spki,
      issuerUniqueID,
      subjectUniqueID,
      extensions,
      outerSig,
      sigValue,
    };
  }

  function parseExtension(extNode) {
    const fields = parseSeq(extNode, 'Extension');
    if (fields.length < 2 || fields.length > 3) throw new DerError('Extension must have 2 or 3 fields');
    const oid = parseOidNode(fields[0], 'extnID OID');
    let critical = false;
    let valueNode;
    if (fields.length === 3) {
      critical = parseBooleanNode(fields[1]);
      valueNode = fields[2];
    } else {
      valueNode = fields[1];
    }
    expectNode(valueNode, 0, 4, false, 'extnValue OCTET STRING');
    const valueBytes = valueNode.content.slice();
    const ext = {
      oid,
      name: oidName(oid),
      critical,
      valueBytes,
      valueHex: toHex(valueBytes, ''),
      inner: null,
      innerError: null,
    };
    try {
      ext.inner = parseDer(valueBytes);
    } catch (err) {
      ext.innerError = err.message;
    }
    return ext;
  }

  function findExtension(extensions, oid) {
    return extensions.find((e) => e.oid === oid) || null;
  }

  // ---------------------------------------------------------------------------
  // Shared extension checks (certificates and CSR extensionRequest attributes)
  // ---------------------------------------------------------------------------

  function checkExtensions(report, extensions, options = {}) {
    const profile = options.profile || 'certificate';
    const subjectEmpty = !!options.subjectEmpty;
    const selfIssued = !!options.selfIssued;

    // Extensions duplicate detection
    const extByOid = new Map();
    const duplicateOids = new Set();
    for (const ext of extensions) {
      if (extByOid.has(ext.oid)) duplicateOids.add(ext.oid);
      else extByOid.set(ext.oid, ext);
    }
    if (duplicateOids.size) {
      for (const oid of duplicateOids) {
        addFinding(report, 'fail', 'RFC5280-4.2-DUP', `Duplicate extension ${oidName(oid)}`, profile === 'csr' ? 'An extensionRequest MUST NOT include more than one instance of a particular extension.' : 'A certificate MUST NOT include more than one instance of a particular extension.', { rfc: 'RFC 5280 §4.2' });
      }
    } else if (extensions.length) {
      addFinding(report, 'pass', 'RFC5280-4.2-DUP', 'No duplicate extension OIDs', `${extensions.length} extension(s).`, { rfc: 'RFC 5280 §4.2' });
    }

    // Parse inner extension values and collect structured data for cross checks.
    const parsedExt = {};
    const parseExt = (oid, parser, label) => {
      const ext = extByOid.get(oid);
      if (!ext) return null;
      if (ext.innerError) {
        addFinding(report, 'fail', 'EXT-MALFORMED', `${label} extension value is not valid DER`, ext.innerError, { rfc: 'RFC 5280 §4.2' });
        return null;
      }
      try {
        const value = parser(ext.inner);
        parsedExt[oid] = value;
        return value;
      } catch (err) {
        addFinding(report, 'fail', 'EXT-MALFORMED', `${label} extension value is malformed`, err.message, { rfc: 'RFC 5280 §4.2' });
        return null;
      }
    };
    const basic = parseExt('2.5.29.19', parseBasicConstraints, 'basicConstraints');
    const ku = parseExt('2.5.29.15', parseKeyUsage, 'keyUsage');
    const eku = parseExt('2.5.29.37', parseExtendedKeyUsage, 'extendedKeyUsage');
    const skiExt = extByOid.get('2.5.29.14');
    let ski = null;
    if (skiExt) {
      if (skiExt.innerError) addFinding(report, 'fail', 'EXT-MALFORMED', 'subjectKeyIdentifier value is malformed', skiExt.innerError, { rfc: 'RFC 5280 §4.2.1.2' });
      else {
        try {
          expectNode(skiExt.inner, 0, 4, false, 'SubjectKeyIdentifier OCTET STRING');
          ski = { keyIdentifier: skiExt.inner.content.slice() };
        } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'subjectKeyIdentifier value is malformed', err.message, { rfc: 'RFC 5280 §4.2.1.2' }); }
      }
    }
    const aki = parseExt('2.5.29.35', parseAuthorityKeyIdentifier, 'authorityKeyIdentifier');
    const sanExt = extByOid.get('2.5.29.17');
    let san = null;
    if (sanExt) {
      if (sanExt.innerError) addFinding(report, 'fail', 'EXT-MALFORMED', 'subjectAltName value is malformed', sanExt.innerError, { rfc: 'RFC 5280 §4.2.1.6' });
      else { try { san = parseGeneralNames(sanExt.inner, 'SubjectAltName'); } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'subjectAltName value is malformed', err.message, { rfc: 'RFC 5280 §4.2.1.6' }); } }
    }
    const sanPresent = !!sanExt;
    const isCA = !!(basic && basic.cA);

    // basicConstraints
    if (basic) {
      const bcCriticalRequired = isCA && ku && ku.usages.includes('keyCertSign');
      if (bcCriticalRequired && !basicConstraintsCritical(extByOid.get('2.5.29.19'))) {
        addFinding(report, 'fail', 'RFC5280-4.2.1.9-CRIT', 'CA basicConstraints is not critical', 'A CA certificate whose public key validates certificate signatures MUST include basicConstraints and mark it critical.', { rfc: 'RFC 5280 §4.2.1.9' });
      } else if (isCA) {
        addFinding(report, 'pass', 'RFC5280-4.2.1.9-CA', 'basicConstraints marks a CA', `cA=TRUE${basic.pathLen !== null ? `, pathLenConstraint=${basic.pathLen}` : ''}${bcCriticalRequired ? ', critical' : ' (CRL-only CA may be non-critical)'}.`, { rfc: 'RFC 5280 §4.2.1.9' });
      } else {
        addFinding(report, 'pass', 'RFC5280-4.2.1.9-EE', 'basicConstraints marks an end-entity certificate', 'cA=FALSE; criticality may be either for end-entity certificates.', { rfc: 'RFC 5280 §4.2.1.9' });
      }
      if (basic.pathLen !== null) {
        if (!basic.cA) {
          addFinding(report, 'fail', 'RFC5280-4.2.1.9-PATHLEN', 'pathLenConstraint present without cA=TRUE', 'CAs MUST NOT include pathLenConstraint unless cA is TRUE and keyUsage asserts keyCertSign.', { rfc: 'RFC 5280 §4.2.1.9' });
        } else if (ku && !ku.usages.includes('keyCertSign')) {
          addFinding(report, 'fail', 'RFC5280-4.2.1.9-PATHLEN', 'pathLenConstraint present but keyUsage lacks keyCertSign', 'CAs MUST NOT include pathLenConstraint unless cA is TRUE and keyUsage asserts keyCertSign.', { rfc: 'RFC 5280 §4.2.1.9' });
        } else {
          addFinding(report, 'pass', 'RFC5280-4.2.1.9-PATHLEN', 'pathLenConstraint is meaningful', `pathLenConstraint=${basic.pathLen}; this bounds non-self-issued intermediate CAs below this certificate.`, { rfc: 'RFC 5280 §4.2.1.9' });
        }
      }
    } else {
      addFinding(report, 'info', 'RFC5280-4.2.1.9-ABSENT', 'basicConstraints is absent', 'The certificate cannot be used to verify certificate signatures. This is valid for an end-entity leaf; a CA certificate used to validate signatures MUST include it (critical).', { rfc: 'RFC 5280 §4.2.1.9' });
    }

    // keyUsage
    if (ku) {
      const kuExt = extByOid.get('2.5.29.15');
      if (ku.usages.length === 0) {
        addFinding(report, 'fail', 'RFC5280-4.2.1.3-EMPTY', 'keyUsage has no bits set', 'When keyUsage appears, at least one bit MUST be set.', { rfc: 'RFC 5280 §4.2.1.3' });
      } else {
        addFinding(report, 'pass', 'RFC5280-4.2.1.3-BITS', 'keyUsage bits decoded', ku.usages.join(', '), { rfc: 'RFC 5280 §4.2.1.3' });
      }
      if (!kuExt.critical) {
        addFinding(report, 'warn', 'RFC5280-4.2.1.3-CRIT', 'keyUsage is not critical', 'When present, conforming CAs SHOULD mark keyUsage critical.', { rfc: 'RFC 5280 §4.2.1.3' });
      } else {
        addFinding(report, 'pass', 'RFC5280-4.2.1.3-CRIT', 'keyUsage is critical', 'Satisfies the SHOULD mark critical recommendation.', { rfc: 'RFC 5280 §4.2.1.3' });
      }
      if (ku.usages.includes('keyCertSign') && !isCA) {
        addFinding(report, 'fail', 'RFC5280-4.2.1.3-KCS', 'keyCertSign set without basicConstraints cA=TRUE', 'If basicConstraints cA is not asserted, keyUsage keyCertSign MUST NOT be asserted.', { rfc: 'RFC 5280 §4.2.1.3, §4.2.1.9' });
      }
      if ((ku.usages.includes('encipherOnly') || ku.usages.includes('decipherOnly')) && !ku.usages.includes('keyAgreement')) {
        addFinding(report, 'fail', 'RFC5280-4.2.1.3-ENC', 'encipherOnly/decipherOnly without keyAgreement', 'These bits are defined only when keyAgreement is also asserted.', { rfc: 'RFC 5280 §4.2.1.3' });
      }
      if (ku.usages.some((u) => /^bit[0-9]+$/.test(u))) {
        addFinding(report, 'fail', 'RFC5280-4.2.1.3-UNKNOWN', 'Unknown keyUsage bit set', 'Only bits 0..8 are defined in RFC 5280.', { rfc: 'RFC 5280 §4.2.1.3' });
      }
    } else {
      addFinding(report, 'info', 'RFC5280-4.2.1.3-ABSENT', 'keyUsage is absent', 'No key-usage restriction is asserted beyond basic constraints/EKU. Conforming CAs MUST include keyUsage for CA keys that validate signatures on certificates/CRLs.', { rfc: 'RFC 5280 §4.2.1.3' });
    }
    if (isCA && !ku) {
      if (profile === 'csr') addFinding(report, 'info', 'CSR-CA-KU-ABSENT', 'CA basicConstraints requested without keyUsage', 'A CSR requesting CA:TRUE should also request keyUsage; the issuing CA decides the final profile.', { rfc: 'RFC 5280 §4.2.1.3, §4.2.1.9' });
      else addFinding(report, 'fail', 'RFC5280-4.2.1.3-CA', 'CA certificate lacks keyUsage', 'CA certificates that validate signatures on certificates or CRLs MUST include keyUsage.', { rfc: 'RFC 5280 §4.2.1.3' });
    } else if (isCA && ku && !ku.usages.includes('keyCertSign') && !ku.usages.includes('cRLSign')) {
      addFinding(report, 'fail', 'RFC5280-4.2.1.3-CA', 'CA certificate keyUsage has neither keyCertSign nor cRLSign', 'A CA key should assert keyCertSign (signs certificates) and/or cRLSign (signs CRLs).', { rfc: 'RFC 5280 §4.2.1.3' });
    } else if (isCA && ku && !ku.usages.includes('keyCertSign')) {
      addFinding(report, 'info', 'RFC5280-4.2.1.3-CRLONLY', 'CA keyUsage lacks keyCertSign', 'This key may sign CRLs (cRLSign) but not certificates; basicConstraints non-critical would then be allowed.', { rfc: 'RFC 5280 §4.2.1.3, §4.2.1.9' });
    }

    // SKI / AKI
    if (skiExt) {
      if (skiExt.critical) addFinding(report, 'fail', 'RFC5280-4.2.1.2-CRIT', 'subjectKeyIdentifier is critical', 'Conforming CAs MUST mark subjectKeyIdentifier NON-critical.', { rfc: 'RFC 5280 §4.2.1.2' });
      else addFinding(report, 'pass', 'RFC5280-4.2.1.2-CRIT', 'subjectKeyIdentifier is non-critical', 'Correct per RFC 5280.', { rfc: 'RFC 5280 §4.2.1.2' });
      if (ski) {
        if (ski.keyIdentifier.length === 0) addFinding(report, 'fail', 'RFC5280-4.2.1.2-EMPTY', 'subjectKeyIdentifier is empty', 'A KeyIdentifier OCTET STRING should not be empty.', { rfc: 'RFC 5280 §4.2.1.2' });
        else addFinding(report, 'pass', 'RFC5280-4.2.1.2-VAL', 'subjectKeyIdentifier present', `${ski.keyIdentifier.length} bytes: ${toHex(ski.keyIdentifier)}`, { rfc: 'RFC 5280 §4.2.1.2' });
      }
    } else if (profile === 'csr') {
      addFinding(report, 'info', 'CSR-SKI-ABSENT', 'subjectKeyIdentifier not requested', 'A CSR is not required to request SKI; the issuing CA can add it to the final certificate.', { rfc: 'RFC 5280 §4.2.1.2; RFC 2986' });
    } else if (isCA) {
      addFinding(report, 'fail', 'RFC5280-4.2.1.2-MISSING', 'CA certificate lacks subjectKeyIdentifier', 'SKI MUST appear in all conforming CA certificates (basicConstraints cA=TRUE).', { rfc: 'RFC 5280 §4.2.1.2' });
    } else {
      addFinding(report, 'warn', 'RFC5280-4.2.1.2-SHOULD', 'subjectKeyIdentifier absent from end-entity certificate', 'SKI SHOULD be included in end-entity certificates.', { rfc: 'RFC 5280 §4.2.1.2' });
    }
    const akiExt = extByOid.get('2.5.29.35');
    if (akiExt) {
      if (akiExt.critical) addFinding(report, 'fail', 'RFC5280-4.2.1.1-CRIT', 'authorityKeyIdentifier is critical', 'Conforming CAs MUST mark authorityKeyIdentifier NON-critical.', { rfc: 'RFC 5280 §4.2.1.1' });
      else addFinding(report, 'pass', 'RFC5280-4.2.1.1-CRIT', 'authorityKeyIdentifier is non-critical', 'Correct per RFC 5280.', { rfc: 'RFC 5280 §4.2.1.1' });
      if (aki) {
        const hasKey = !!aki.keyIdentifier;
        const hasIssuer = !!aki.authorityCertIssuer;
        const hasSerial = !!aki.authorityCertSerialNumber;
        if (hasIssuer !== hasSerial) addFinding(report, 'fail', 'RFC5280-4.2.1.1-PAIR', 'AKI issuer and serial number not paired', 'authorityCertIssuer and authorityCertSerialNumber MUST be used together.', { rfc: 'RFC 5280 §4.2.1.1' });
        if (hasKey) addFinding(report, 'pass', 'RFC5280-4.2.1.1-KEYID', 'AKI keyIdentifier present', toHex(aki.keyIdentifier), { rfc: 'RFC 5280 §4.2.1.1' });
        else if (!selfIssued) addFinding(report, 'fail', 'RFC5280-4.2.1.1-KEYID-MISSING', 'AKI keyIdentifier absent', 'The keyIdentifier field MUST be included in certificates generated by conforming CAs (only self-signed CA certificates may omit AKI/keyIdentifier).', { rfc: 'RFC 5280 §4.2.1.1' });
        else addFinding(report, 'info', 'RFC5280-4.2.1.1-SELF', 'AKI lacks keyIdentifier on a self-signed certificate', 'A self-signed CA certificate may omit AKI; issuer/serial still identifies the issuer.', { rfc: 'RFC 5280 §4.2.1.1' });
        if (selfIssued && ski && hasKey && !rawEqual(ski.keyIdentifier, aki.keyIdentifier)) addFinding(report, 'warn', 'AKI-SELF-DIFF', 'Self-signed AKI does not match SKI', 'On a self-signed certificate the AKI keyIdentifier would normally equal the certificate SKI.', { rfc: 'RFC 5280 §4.2.1.1' });
        if (selfIssued && ski && hasKey && rawEqual(ski.keyIdentifier, aki.keyIdentifier)) addFinding(report, 'pass', 'AKI-SELF-MATCH', 'Self-signed AKI matches SKI', 'keyIdentifier equals the certificate subjectKeyIdentifier.', { rfc: 'RFC 5280 §4.2.1.1' });
      }
    } else if (profile === 'csr') {
      addFinding(report, 'info', 'CSR-AKI-ABSENT', 'authorityKeyIdentifier not requested', 'A CSR normally has no issuer certificate yet; the issuing CA adds AKI (keyIdentifier) to the final certificate.', { rfc: 'RFC 5280 §4.2.1.1; RFC 2986' });
    } else if (selfIssued) {
      addFinding(report, 'info', 'RFC5280-4.2.1.1-MISSING-SELF', 'AKI absent on self-signed certificate', 'A self-signed CA certificate may omit AKI; this is allowed.', { rfc: 'RFC 5280 §4.2.1.1' });
    } else {
      addFinding(report, 'fail', 'RFC5280-4.2.1.1-MISSING', 'authorityKeyIdentifier is absent', 'Conforming CAs MUST include AKI/keyIdentifier in issued certificates.', { rfc: 'RFC 5280 §4.2.1.1' });
    }

    // EKU
    if (eku) {
      const ekuExt = extByOid.get('2.5.29.37');
      const oids = eku.map((e) => e.oid);
      if (new Set(oids).size !== oids.length) addFinding(report, 'warn', 'RFC5280-4.2.1.12-DUP', 'Duplicate key purpose OID in EKU', 'Each KeyPurposeId should appear once.', { rfc: 'RFC 5280 §4.2.1.12' });
      const anyEku = oids.includes('2.5.29.37.0');
      if (anyEku && ekuExt.critical) addFinding(report, 'warn', 'RFC5280-4.2.1.12-ANY', 'EKU is critical and contains anyExtendedKeyUsage', 'Conforming CAs SHOULD NOT mark EKU critical when anyExtendedKeyUsage is present.', { rfc: 'RFC 5280 §4.2.1.12' });
      if (!anyEku && eku.some((e) => e.oid === '1.3.6.1.5.5.7.3.1') && ku) {
        const kuOk = ['digitalSignature', 'keyEncipherment', 'keyAgreement'].some((u) => ku.usages.includes(u));
        if (!kuOk) addFinding(report, 'warn', 'RFC5280-4.2.1.12-KU', 'serverAuth EKU has no compatible keyUsage', `keyUsage is ${ku.usages.join(', ') || '(none)'}; serverAuth may be consistent with digitalSignature, keyEncipherment or keyAgreement.`, { rfc: 'RFC 5280 §4.2.1.12' });
      }
      if (eku.some((e) => e.oid === '1.3.6.1.5.5.7.3.9') && ku && !['digitalSignature', 'nonRepudiation'].some((u) => ku.usages.includes(u))) addFinding(report, 'warn', 'RFC5280-EKU-OCSP', 'OCSPSigning EKU has no compatible keyUsage', 'OCSPSigning is consistent with digitalSignature and/or nonRepudiation.', { rfc: 'RFC 5280 §4.2.1.12' });
      addFinding(report, 'pass', 'RFC5280-4.2.1.12', 'extendedKeyUsage decoded', eku.map((e) => e.name).join(', '), { rfc: 'RFC 5280 §4.2.1.12' });
    }

    // SAN / subject rules
    if (san) {
      addFinding(report, 'pass', 'RFC5280-4.2.1.6', 'subjectAltName decoded', san.map(describeGeneralName).join('; '), { rfc: 'RFC 5280 §4.2.1.6' });
      checkGeneralNamesValues(report, san, 'subjectAltName', 'RFC 5280 §4.2.1.6');
    }
    if (subjectEmpty) {
      if (profile === 'csr') {
        if (!sanExt) addFinding(report, 'info', 'CSR-EMPTY-SUBJECT', 'Subject DN is empty and no SAN is requested', 'An empty subject is allowed only when the final certificate contains a critical subjectAltName; the issuing CA must supply it.', { rfc: 'RFC 5280 §4.1.2.6, §4.2.1.6' });
        else if (!sanExt.critical) addFinding(report, 'warn', 'CSR-EMPTY-SUBJECT-SAN-CRIT', 'Empty subject DN requests non-critical SAN', 'If the CA issues with an empty subject, the final subjectAltName must be marked critical.', { rfc: 'RFC 5280 §4.1.2.6, §4.2.1.6' });
        else addFinding(report, 'pass', 'CSR-EMPTY-SUBJECT-SAN-CRIT', 'Empty subject DN with critical SAN request', 'Consistent with RFC 5280 §4.1.2.6, §4.2.1.6.', { rfc: 'RFC 5280 §4.1.2.6, §4.2.1.6' });
      } else if (!sanExt) addFinding(report, 'fail', 'RFC5280-4.2.1.6-EMPTY', 'Empty subject DN without subjectAltName', 'If the subject DN is an empty sequence, the issuing CA MUST include subjectAltName.', { rfc: 'RFC 5280 §4.1.2.6, §4.2.1.6' });
      else if (!sanExt.critical) addFinding(report, 'fail', 'RFC5280-4.2.1.6-EMPTY-CRIT', 'Empty subject DN requires critical SAN', 'The required subjectAltName extension MUST be marked critical when subject DN is empty.', { rfc: 'RFC 5280 §4.2.1.6' });
      else addFinding(report, 'pass', 'RFC5280-4.2.1.6-EMPTY-CRIT', 'Empty subject DN with critical SAN', 'Satisfies the empty-subject SAN rule.', { rfc: 'RFC 5280 §4.2.1.6' });
    } else if (sanExt && sanExt.critical) {
      addFinding(report, 'warn', 'RFC5280-4.2.1.6-CRIT', 'subjectAltName is critical on a certificate with non-empty subject', 'Conforming CAs SHOULD mark subjectAltName non-critical when the subject DN is non-empty.', { rfc: 'RFC 5280 §4.2.1.6' });
    }

    // IAN
    const ianExt = extByOid.get('2.5.29.18');
    if (ianExt) {
      if (ianExt.critical) addFinding(report, 'warn', 'RFC5280-4.2.1.7-CRIT', 'issuerAltName is critical', 'Where present, conforming CAs SHOULD mark issuerAltName non-critical.', { rfc: 'RFC 5280 §4.2.1.7' });
      else addFinding(report, 'pass', 'RFC5280-4.2.1.7-CRIT', 'issuerAltName is non-critical', 'Correct per RFC 5280.', { rfc: 'RFC 5280 §4.2.1.7' });
      if (ianExt.innerError) addFinding(report, 'fail', 'EXT-MALFORMED', 'issuerAltName value is malformed', ianExt.innerError, { rfc: 'RFC 5280 §4.2.1.7' });
      else { try { const ian = parseGeneralNames(ianExt.inner, 'IssuerAltName'); checkGeneralNamesValues(report, ian, 'issuerAltName', 'RFC 5280 §4.2.1.7'); } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'issuerAltName value is malformed', err.message, { rfc: 'RFC 5280 §4.2.1.7' }); } }
    }

    // Identity-related access info
    for (const [oidKey, label, rfcRef] of [['1.3.6.1.5.5.7.1.1', 'authorityInfoAccess', 'RFC 5280 §4.2.2.1'], ['1.3.6.1.5.5.7.1.11', 'subjectInfoAccess', 'RFC 5280 §4.2.2.2']]) {
      const ext = extByOid.get(oidKey);
      if (!ext) continue;
      if (ext.critical) addFinding(report, 'fail', `${label}-CRIT`, `${label} is critical`, `Conforming CAs MUST mark ${label} NON-critical.`, { rfc: rfcRef });
      else addFinding(report, 'pass', `${label}-CRIT`, `${label} is non-critical`, 'Correct per RFC 5280.', { rfc: rfcRef });
      try {
        const entries = parseAccessInfo(ext.inner);
        addFinding(report, 'pass', `${label}-VAL`, `${label} decoded`, entries.map((e) => `${e.methodName} -> ${describeGeneralName(e.location)}`).join('; '), { rfc: rfcRef });
        for (const e of entries) {
          if (['OCSP', 'caIssuers'].includes(e.methodName) && e.location.type !== 'uniformResourceIdentifier') addFinding(report, 'warn', `${label}-URI`, `${label} ${e.methodName} location is not a URI`, `Got ${describeGeneralName(e.location)}; RFC 5280 recommends URI (HTTP/LDAP) for these access methods.`, { rfc: rfcRef });
          if (e.location.type === 'uniformResourceIdentifier') checkUriValue(report, e.location.value, label, rfcRef);
        }
      } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', `${label} value is malformed`, err.message, { rfc: rfcRef }); }
    }

    // CRLDP / freshestCRL
    for (const [oidKey, label, rfcRef, mustNonCritical] of [['2.5.29.31', 'crlDistributionPoints', 'RFC 5280 §4.2.1.13', false], ['2.5.29.46', 'freshestCRL', 'RFC 5280 §4.2.1.15', true]]) {
      const ext = extByOid.get(oidKey);
      if (!ext) continue;
      if (ext.critical) {
        addFinding(report, mustNonCritical ? 'fail' : 'warn', `${label}-CRIT`, `${label} is critical`, mustNonCritical ? 'Conforming CAs MUST mark freshestCRL NON-critical.' : 'The cRLDistributionPoints extension SHOULD be non-critical.', { rfc: rfcRef });
      } else addFinding(report, 'pass', `${label}-CRIT`, `${label} is non-critical`, 'Correct per RFC 5280.', { rfc: rfcRef });
      try {
        const points = parseCrlDistributionPoints(ext.inner, label);
        addFinding(report, 'pass', `${label}-VAL`, `${label} decoded`, points.map(describeDistributionPoint).join(' || '), { rfc: rfcRef });
        for (const p of points) {
          if (!p.distributionPoint && !p.cRLIssuer) addFinding(report, 'fail', 'RFC5280-CRLDP-REASONS', 'DistributionPoint contains only reasons', 'A DistributionPoint MUST NOT consist only of reasons; distributionPoint or cRLIssuer must be present.', { rfc: rfcRef });
          if (p.distributionPoint && p.distributionPoint.kind === 'relativeName') addFinding(report, 'warn', 'RFC5280-CRLDP-REL', 'DistributionPoint uses nameRelativeToCRLIssuer', 'Conforming CAs SHOULD NOT use nameRelativeToCRLIssuer.', { rfc: rfcRef });
          if (p.distributionPoint && p.distributionPoint.kind === 'fullName' && !p.distributionPoint.names.some((n) => n.type === 'uniformResourceIdentifier' && /^(https?|ldap):/i.test(n.value))) addFinding(report, 'warn', 'RFC5280-CRLDP-URI', 'DistributionPoint fullName lacks LDAP or HTTP URI', 'DistributionPointName SHOULD include at least one LDAP or HTTP URI.', { rfc: rfcRef });
          if (p.distributionPoint && p.distributionPoint.kind === 'fullName') {
            for (const n of p.distributionPoint.names) if (n.type === 'uniformResourceIdentifier') checkUriValue(report, n.value, label, rfcRef);
          }
        }
      } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', `${label} value is malformed`, err.message, { rfc: rfcRef }); }
    }

    // certificatePolicies
    const cpExt = extByOid.get('2.5.29.32');
    if (cpExt) {
      try {
        const policies = parseCertificatePolicies(cpExt.inner);
        addFinding(report, 'pass', 'RFC5280-CP-VAL', 'certificatePolicies decoded', policies.map((p) => `${p.oid}${p.name !== p.oid ? ` (${p.name})` : ''}${p.qualifiers.length ? ` [${p.qualifiers.map((q) => q.name).join(', ')}]` : ''}`).join('; '), { rfc: 'RFC 5280 §4.2.1.4' });
        const seen = new Set();
        for (const p of policies) {
          if (seen.has(p.oid)) addFinding(report, 'fail', 'RFC5280-4.2.1.4-DUP', 'Duplicate certificate policy OID', `Policy ${p.oid} appears more than once; each policy OID MUST appear at most once.`, { rfc: 'RFC 5280 §4.2.1.4' });
          seen.add(p.oid);
          for (const q of p.qualifiers) {
            if (q.name === 'CPS') {
              if (!/^[A-Za-z][A-Za-z0-9+.-]*:/.test(q.cps || '')) addFinding(report, 'fail', 'RFC5280-CP-CPS', 'CPS qualifier is not an absolute URI', `policy ${p.oid}: ${JSON.stringify(q.cps || '')}`, { rfc: 'RFC 5280 §4.2.1.4' });
              else checkUriValue(report, q.cps, 'CPS qualifier', 'RFC 5280 §4.2.1.4');
            } else if (q.name === 'userNotice' && q.userNotice) {
              const un = q.userNotice;
              if (un.noticeRef) {
                if (un.noticeRef.noticeNumbers.length === 0) addFinding(report, 'fail', 'RFC5280-CP-NOTICENUMS', 'userNotice noticeNumbers is empty', 'noticeNumbers is SEQUENCE OF INTEGER and should contain at least one number.', { rfc: 'RFC 5280 §4.2.1.4' });
                if (un.noticeRef.organization.length === 0 || un.noticeRef.organization.length > 200) addFinding(report, 'fail', 'RFC5280-CP-ORG', 'noticeRef organization length invalid', `organization DisplayText must be 1..200 characters (got ${un.noticeRef.organization.length}).`, { rfc: 'RFC 5280 §4.2.1.4' });
                if (!isCA && un.explicitTextTag !== undefined) { /* allowed */ }
              }
              if (un.explicitText !== undefined) {
                if (un.explicitText.length < 1 || un.explicitText.length > 200) addFinding(report, 'fail', 'RFC5280-CP-EXPLICIT-LEN', 'explicitText length out of range', `explicitText must be 1..200 characters (got ${un.explicitText.length}).`, { rfc: 'RFC 5280 §4.2.1.4, RFC 6818 §3' });
                if (un.explicitTextTag === 22) addFinding(report, 'fail', 'RFC6818-EXPLICIT-IA5', 'explicitText encoded as IA5String', 'RFC 6818 §3: conforming CAs MUST NOT encode explicitText as IA5String. Prefer UTF8String.', { rfc: 'RFC 6818 §3' });
                else if (un.explicitTextTag === 26 || un.explicitTextTag === 30) addFinding(report, 'warn', 'RFC6818-EXPLICIT-ENC', 'explicitText uses VisibleString or BMPString', 'RFC 6818 §3: SHOULD use UTF8String; VisibleString/BMPString are acceptable but less preferred.', { rfc: 'RFC 6818 §3' });
                else if (un.explicitTextTag === 12) addFinding(report, 'pass', 'RFC6818-EXPLICIT-UTF8', 'explicitText uses UTF8String', 'Preferred encoding.', { rfc: 'RFC 6818 §3' });
                if (/[\u0000-\u001f\u007f-\u009f]/.test(un.explicitText)) addFinding(report, 'warn', 'RFC6818-EXPLICIT-CTRL', 'explicitText contains control characters', 'RFC 6818 §3 says explicitText SHOULD NOT include C0/C1 control characters.', { rfc: 'RFC 6818 §3' });
                if ((un.explicitTextTag === 12 || un.explicitTextTag === 30) && un.explicitText.normalize('NFC') !== un.explicitText) addFinding(report, 'warn', 'RFC6818-EXPLICIT-NFC', 'explicitText is not NFC-normalized', 'When UTF8String/BMPString is used, character sequences SHOULD be Unicode NFC.', { rfc: 'RFC 6818 §3' });
              }
              if (un.noticeRef && isCA) addFinding(report, 'info', 'RFC5280-CP-NOTICEREF', 'userNotice noticeRef present', 'RFC 5280 says noticeRef SHOULD only be present in end-entity certificates; it may be present here.', { rfc: 'RFC 5280 §4.2.1.4' });
            }
          }
        }
      } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'certificatePolicies value is malformed', err.message, { rfc: 'RFC 5280 §4.2.1.4' }); }
    }

    // policyConstraints / policyMappings / inhibitAnyPolicy
    const pcExt = extByOid.get('2.5.29.36');
    if (pcExt) {
      if (!pcExt.critical) addFinding(report, 'fail', 'RFC5280-4.2.1.11-CRIT', 'policyConstraints is not critical', 'Conforming CAs MUST mark policyConstraints CRITICAL.', { rfc: 'RFC 5280 §4.2.1.11' });
      else addFinding(report, 'pass', 'RFC5280-4.2.1.11-CRIT', 'policyConstraints is critical', 'Correct per RFC 5280.', { rfc: 'RFC 5280 §4.2.1.11' });
      try {
        const pc = parsePolicyConstraints(pcExt.inner);
        if (!Object.keys(pc).length) addFinding(report, 'fail', 'RFC5280-4.2.1.11-EMPTY', 'policyConstraints is empty', 'Conforming CAs MUST NOT issue certificates where policyConstraints is an empty sequence.', { rfc: 'RFC 5280 §4.2.1.11' });
        else addFinding(report, 'pass', 'RFC5280-4.2.1.11-VAL', 'policyConstraints decoded', JSON.stringify(pc), { rfc: 'RFC 5280 §4.2.1.11' });
        for (const [k, v] of Object.entries(pc)) if (BigInt(v) < 0n) addFinding(report, 'fail', 'RFC5280-4.2.1.11-NEG', `policyConstraints ${k} is negative`, `SkipCerts must be non-negative, got ${v}.`, { rfc: 'RFC 5280 §4.2.1.11' });
      } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'policyConstraints value is malformed', err.message, { rfc: 'RFC 5280 §4.2.1.11' }); }
    }
    const pmExt = extByOid.get('2.5.29.33');
    if (pmExt) {
      if (!pmExt.critical) addFinding(report, 'warn', 'RFC5280-4.2.1.5-CRIT', 'policyMappings is not critical', 'Conforming CAs SHOULD mark policyMappings critical.', { rfc: 'RFC 5280 §4.2.1.5' });
      else addFinding(report, 'pass', 'RFC5280-4.2.1.5-CRIT', 'policyMappings is critical', 'Satisfies SHOULD critical.', { rfc: 'RFC 5280 §4.2.1.5' });
      try {
        const mappings = parsePolicyMappings(pmExt.inner);
        for (const m of mappings) {
          if (m.issuerDomainPolicy === '2.5.29.32.0' || m.subjectDomainPolicy === '2.5.29.32.0') addFinding(report, 'fail', 'RFC5280-4.2.1.5-ANY', 'policyMappings maps anyPolicy', 'Policies MUST NOT be mapped to or from anyPolicy (2.5.29.32.0).', { rfc: 'RFC 5280 §4.2.1.5' });
        }
        addFinding(report, 'pass', 'RFC5280-4.2.1.5-VAL', 'policyMappings decoded', mappings.map((m) => `${m.issuerDomainPolicy}:${m.subjectDomainPolicy}`).join(', '), { rfc: 'RFC 5280 §4.2.1.5' });
        if (cpExt && parsedExt['2.5.29.32']) {
          const policyOids = new Set(parsedExt['2.5.29.32'].map((p) => p.oid));
          for (const m of mappings) if (!policyOids.has(m.issuerDomainPolicy)) addFinding(report, 'warn', 'RFC5280-4.2.1.5-ASSERT', 'policyMappings issuerDomainPolicy not asserted in certificatePolicies', `Policy ${m.issuerDomainPolicy} SHOULD also be asserted in certificatePolicies in the same certificate.`, { rfc: 'RFC 5280 §4.2.1.5' });
        }
      } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'policyMappings value is malformed', err.message, { rfc: 'RFC 5280 §4.2.1.5' }); }
    }
    const iapExt = extByOid.get('2.5.29.54');
    if (iapExt) {
      if (!iapExt.critical) addFinding(report, 'fail', 'RFC5280-4.2.1.14-CRIT', 'inhibitAnyPolicy is not critical', 'Conforming CAs MUST mark inhibitAnyPolicy CRITICAL.', { rfc: 'RFC 5280 §4.2.1.14' });
      else addFinding(report, 'pass', 'RFC5280-4.2.1.14-CRIT', 'inhibitAnyPolicy is critical', 'Correct per RFC 5280.', { rfc: 'RFC 5280 §4.2.1.14' });
      try {
        const iv = parseIntegerNode(iapExt.inner);
        if (iv.negative) addFinding(report, 'fail', 'RFC5280-4.2.1.14-NEG', 'inhibitAnyPolicy is negative', 'SkipCerts must be non-negative.', { rfc: 'RFC 5280 §4.2.1.14' });
        else addFinding(report, 'pass', 'RFC5280-4.2.1.14-VAL', 'inhibitAnyPolicy decoded', iv.value.toString(), { rfc: 'RFC 5280 §4.2.1.14' });
        if (!isCA) addFinding(report, 'warn', 'RFC5280-4.2.1.14-CA', 'inhibitAnyPolicy on a non-CA certificate', 'This extension is intended for certificates issued to CAs.', { rfc: 'RFC 5280 §4.2.1.14' });
      } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'inhibitAnyPolicy value is malformed', err.message, { rfc: 'RFC 5280 §4.2.1.14' }); }
    }

    // nameConstraints
    const ncExt = extByOid.get('2.5.29.30');
    if (ncExt) {
      if (!ncExt.critical) addFinding(report, 'fail', 'RFC5280-4.2.1.10-CRIT', 'nameConstraints is not critical', 'Conforming CAs MUST mark nameConstraints CRITICAL.', { rfc: 'RFC 5280 §4.2.1.10' });
      else addFinding(report, 'pass', 'RFC5280-4.2.1.10-CRIT', 'nameConstraints is critical', 'Correct per RFC 5280.', { rfc: 'RFC 5280 §4.2.1.10' });
      if (!isCA) addFinding(report, 'fail', 'RFC5280-4.2.1.10-CA', 'nameConstraints on a non-CA certificate', 'The nameConstraints extension MUST be used only in a CA certificate.', { rfc: 'RFC 5280 §4.2.1.10' });
      try {
        const nc = parseNameConstraints(ncExt.inner);
        if (!nc.permitted && !nc.excluded) addFinding(report, 'fail', 'RFC5280-4.2.1.10-EMPTY', 'nameConstraints is empty', 'Conforming CAs MUST NOT issue certificates where nameConstraints is empty.', { rfc: 'RFC 5280 §4.2.1.10' });
        for (const [kind, list] of [['permitted', nc.permitted], ['excluded', nc.excluded]]) {
          if (!list) continue;
          for (const st of list) {
            if (st.minimum && st.minimum.value !== '0') addFinding(report, 'fail', 'RFC5280-4.2.1.10-MIN', 'nameConstraints minimum is not zero', 'Within this profile minimum MUST be zero.', { rfc: 'RFC 5280 §4.2.1.10' });
            if (st.maximum) addFinding(report, 'fail', 'RFC5280-4.2.1.10-MAX', 'nameConstraints maximum is present', 'Within this profile maximum MUST be absent.', { rfc: 'RFC 5280 §4.2.1.10' });
            if (st.base.type === 'iPAddress') {
              const b = st.base.value;
              if (b.length !== 8 && b.length !== 32) addFinding(report, 'fail', 'RFC5280-4.2.1.10-IP', 'nameConstraints IP length invalid', `IP constraint must be 8 octets (IPv4 address+mask) or 32 octets (IPv6 address+mask); got ${b.length}.`, { rfc: 'RFC 5280 §4.2.1.10' });
              else addFinding(report, 'pass', 'RFC5280-4.2.1.10-IP', 'nameConstraints IP address/mask length valid', `${b.length} octets (${b.length === 8 ? 'IPv4 address + mask' : 'IPv6 address + mask'}).`, { rfc: 'RFC 5280 §4.2.1.10' });
            }
            if (['registeredID', 'x400Address', 'ediPartyName', 'otherName'].includes(st.base.type)) addFinding(report, 'warn', 'RFC5280-4.2.1.10-FORM', `nameConstraints on ${st.base.type}`, 'RFC 5280 says CAs SHOULD NOT impose name constraints on x400Address, ediPartyName or registeredID; otherName semantics are not defined by RFC 5280.', { rfc: 'RFC 5280 §4.2.1.10' });
            if (['dNSName', 'uniformResourceIdentifier', 'rfc822Name'].includes(st.base.type)) checkNameConstraintBase(report, st.base, kind);
            if (['directoryName', 'otherName', 'registeredID'].includes(st.base.type)) checkGeneralNameValue(report, st.base, `nameConstraints ${kind}`, 'RFC 5280 §4.2.1.10');
          }
        }
        addFinding(report, 'pass', 'RFC5280-4.2.1.10-VAL', 'nameConstraints structure decoded', describeNameConstraints(nc), { rfc: 'RFC 5280 §4.2.1.10' });
      } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'nameConstraints value is malformed', err.message, { rfc: 'RFC 5280 §4.2.1.10' }); }
    }

    // TLS feature
    const tfExt = extByOid.get('1.3.6.1.5.5.7.1.24');
    if (tfExt) {
      if (tfExt.critical) addFinding(report, 'warn', 'RFC7633-CRIT', 'tlsfeature is critical', 'RFC 7633 §3: the TLS feature extension SHOULD NOT be marked critical (legacy clients reject and backward compatibility breaks).', { rfc: 'RFC 7633 §3' });
      else addFinding(report, 'pass', 'RFC7633-CRIT', 'tlsfeature is non-critical', 'Correct per RFC 7633 recommendation.', { rfc: 'RFC 7633 §3' });
      try {
        const feats = parseTlsFeature(tfExt.inner);
        addFinding(report, 'pass', 'RFC7633-VAL', 'tlsfeature decoded', feats.map((f) => f === '5' ? 'status_request(5)' : f === '17' ? 'status_request_v2(17)' : f).join(', '), { rfc: 'RFC 7633 §3' });
      } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'tlsfeature value is malformed', err.message, { rfc: 'RFC 7633 §3' }); }
    }

    // noCheck
    const noCheckExt = extByOid.get('1.3.6.1.5.5.7.48.1.5');
    if (noCheckExt) {
      if (noCheckExt.critical) addFinding(report, 'warn', 'RFC6960-NOCHECK-CRIT', 'noCheck is critical', 'RFC 6960 §4.2.2.2.1: id-pkix-ocsp-nocheck SHOULD be non-critical.', { rfc: 'RFC 6960 §4.2.2.2.1' });
      else addFinding(report, 'pass', 'RFC6960-NOCHECK-CRIT', 'noCheck is non-critical', 'Correct per RFC 6960 recommendation.', { rfc: 'RFC 6960 §4.2.2.2.1' });
      if (noCheckExt.innerError || noCheckExt.inner.cls !== 0 || noCheckExt.inner.tag !== 5 || noCheckExt.inner.content.length !== 0) addFinding(report, 'fail', 'RFC6960-NOCHECK-VAL', 'noCheck value is not ASN.1 NULL', 'RFC 6960 §4.2.2.2.1: the value of the extension SHALL be NULL.', { rfc: 'RFC 6960 §4.2.2.2.1' });
      else addFinding(report, 'pass', 'RFC6960-NOCHECK-VAL', 'noCheck value is NULL', 'Matches RFC 6960.', { rfc: 'RFC 6960 §4.2.2.2.1' });
    }

    // proxyCertInfo
    const pciExt = extByOid.get('1.3.6.1.5.5.7.1.14');
    if (pciExt) {
      if (!pciExt.critical) addFinding(report, 'fail', 'RFC3820-CRIT', 'proxyCertInfo is not critical', 'RFC 3820 §3.8: a Proxy Certificate MUST mark the proxyCertInfo extension critical.', { rfc: 'RFC 3820 §3.8' });
      else addFinding(report, 'pass', 'RFC3820-CRIT', 'proxyCertInfo is critical', 'Correct per RFC 3820.', { rfc: 'RFC 3820 §3.8' });
      try {
        const pci = parseProxyCertInfo(pciExt.inner);
        if (['1.3.6.1.5.5.7.21.1', '1.3.6.1.5.5.7.21.2'].includes(pci.language) && pci.policy) addFinding(report, 'fail', 'RFC3820-POLICY', 'proxyCertInfo policy present for standard language', 'RFC 3820 §3.8: for id-ppl-inheritAll and id-ppl-independent, policy MUST NOT be present.', { rfc: 'RFC 3820 §3.8' });
        addFinding(report, 'pass', 'RFC3820-VAL', 'proxyCertInfo decoded', `language=${pci.languageName} (${pci.language})${pci.pathLen !== null ? `, pathlen=${pci.pathLen}` : ''}${pci.policy ? `, policy=${pci.policy.length} bytes` : ''}`, { rfc: 'RFC 3820 §3.8' });
      } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'proxyCertInfo value is malformed', err.message, { rfc: 'RFC 3820 §3.8' }); }
    }

    // Netscape / private / unknown critical
    for (const ext of extensions) {
      if (ext.oid.startsWith('2.16.840.1.113730.1.')) addFinding(report, 'warn', 'NETSCAPE-EXT', `Deprecated Netscape extension ${ext.name}`, 'Not defined by RFC 5280 (legacy/non-standard); modern validators may ignore it. Prefer basicConstraints/keyUsage/extendedKeyUsage.', { rfc: 'RFC 5280 §4.2 (not defined)' });
    }
    const knownChecked = new Set(['2.5.29.14','2.5.29.15','2.5.29.17','2.5.29.18','2.5.29.19','2.5.29.30','2.5.29.31','2.5.29.32','2.5.29.33','2.5.29.35','2.5.29.36','2.5.29.37','2.5.29.46','2.5.29.54','1.3.6.1.5.5.7.1.1','1.3.6.1.5.5.7.1.11','1.3.6.1.5.5.7.1.14','1.3.6.1.5.5.7.1.24','1.3.6.1.5.5.7.48.1.5']);
    for (const ext of extensions) {
      if (ext.oid.startsWith('2.16.840.1.113730.1.')) continue;
      if (!knownChecked.has(ext.oid)) {
        addFinding(report, ext.critical ? 'warn' : 'info', 'EXT-UNKNOWN', `Unrecognised extension ${ext.name}${ext.critical ? ' (critical)' : ''}`, ext.critical ? 'This extension is marked critical but this checker does not know its semantics. A relying party that does not recognise a critical extension MUST reject the certificate (RFC 5280 §4.2).' : 'Non-critical extension not checked; relying parties may ignore it.', { rfc: 'RFC 5280 §4.2' });
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Certificate checks
  // ---------------------------------------------------------------------------

  function checkCertificate(input) {
    const report = createReport('certificate', 'X.509 certificate');
    report.limitations = [
      'Static structural and extension checks only. No cryptographic signature verification, chain building/trust validation, name-constraints path processing, policy-tree validation, or revocation status check is performed.',
      'Extensions unknown to this checker are reported as warnings when marked critical and informational otherwise; a relying party that does not recognise a critical extension must reject the certificate.',
      'RFC 5280 is the core profile; RFC 6818 updates explicitText rules. TLS hostname-matching rules (RFC 9525) are only noted where relevant.',
    ];
    let parsedInput;
    try {
      parsedInput = parsePemOrDer(input);
    } catch (err) {
      addFinding(report, 'fail', 'INPUT-PARSE', 'Input could not be decoded', err.message, { rfc: 'RFC 5280 §4.1 (certificate encoding)' });
      return finalizeReport(report);
    }
    if (parsedInput.kind === 'crl' || parsedInput.kind === 'csr') {
      addFinding(report, 'fail', 'INPUT-KIND', 'Input is not an X.509 certificate', `The PEM block is a ${parsedInput.kind}; choose the matching input type or use auto-detect.`, { rfc: 'RFC 5280 §4.1' });
      return finalizeReport(report);
    }
    if (parsedInput.extraCertificates) {
      addFinding(report, 'info', 'INPUT-MULTI', 'Multiple PEM certificates found', `Only the first certificate is checked; ${parsedInput.extraCertificates} additional PEM certificate block(s) were ignored.`, {});
    }
    let cert;
    try {
      cert = parseCertificateDer(parsedInput.der);
    } catch (err) {
      addFinding(report, 'fail', 'CERT-DER', 'Certificate DER could not be parsed', err.message, { rfc: 'RFC 5280 §4.1; ITU-T X.690 DER' });
      return finalizeReport(report);
    }

    addOverview(report, 'Input format', parsedInput.format.toUpperCase());
    addOverview(report, 'Version', `v${cert.version + 1}${cert.versionExplicit ? '' : ' (default omitted)'}`);
    addOverview(report, 'Serial number', `${cert.serial.value.toString()} (0x${cert.serial.octets.length ? toHex(cert.serial.octets, '').replace(/^00/, '') : ''})`);
    addOverview(report, 'Signature algorithm', `${cert.outerSig.name} (${cert.outerSig.oid})`);
    addOverview(report, 'Issuer', cert.issuer.text || '(empty)');
    addOverview(report, 'Subject', cert.subject.text || '(empty)');
    addOverview(report, 'Not before', `${cert.validity.notBefore.iso} (${cert.validity.notBefore.kind})`);
    addOverview(report, 'Not after', `${cert.validity.notAfter.iso} (${cert.validity.notAfter.kind})`);
    addOverview(report, 'Public key', `${cert.spki.alg.name} (${cert.spki.alg.oid}) ${cert.spki.details}`);
    addOverview(report, 'Extensions', cert.extensions.length ? cert.extensions.map((e) => `${e.name}${e.critical ? ' [critical]' : ''}`).join(', ') : '(none)');

    // Version and optional fields
    if (!cert.versionExplicit && cert.version === 0 && (cert.extensions.length || cert.issuerUniqueID || cert.subjectUniqueID)) {
      addFinding(report, 'fail', 'RFC5280-4.1.2.1', 'Version does not allow the optional fields present', 'Version v1 (default, omitted) cannot contain unique identifiers or extensions.', { rfc: 'RFC 5280 §4.1.2.1, §4.1.2.8, §4.1.2.9' });
    } else if (cert.version === 0) {
      addFinding(report, 'pass', 'RFC5280-4.1.2.1', 'Version is v1', 'No optional fields present; v1 is syntactically consistent.', { rfc: 'RFC 5280 §4.1.2.1' });
    } else if (cert.version === 1) {
      addFinding(report, 'pass', 'RFC5280-4.1.2.1', 'Version is v2', 'Unique identifiers are the only optional fields allowed in v2.', { rfc: 'RFC 5280 §4.1.2.1' });
    } else {
      addFinding(report, 'pass', 'RFC5280-4.1.2.1', 'Version is v3', 'Extensions are permitted only in v3.', { rfc: 'RFC 5280 §4.1.2.1' });
    }
    if (cert.versionExplicit && cert.version === 0) {
      addFinding(report, 'warn', 'DER-DEFAULT-VERSION', 'DEFAULT value v1 explicitly encoded', 'DER normally omits a DEFAULT field (version v1 = 0); explicit encoding is not canonical DER.', { rfc: 'ITU-T X.690 §11.5 (DEFAULT values)' });
    }
    if (cert.issuerUniqueID || cert.subjectUniqueID) {
      addFinding(report, 'warn', 'RFC5280-4.1.2.8', 'Unique identifiers present', 'Conforming CAs MUST NOT generate issuerUniqueID or subjectUniqueID fields; they are retained only for parsing legacy certificates.', { rfc: 'RFC 5280 §4.1.2.8' });
    }

    // Serial
    if (cert.serial.negative) {
      addFinding(report, 'fail', 'RFC5280-4.1.2.2', 'Serial number is negative', 'Certificate serial numbers MUST be positive integers.', { rfc: 'RFC 5280 §4.1.2.2' });
    } else if (cert.serial.value === 0n) {
      addFinding(report, 'fail', 'RFC5280-4.1.2.2', 'Serial number is zero', 'Certificate serial numbers MUST be positive integers.', { rfc: 'RFC 5280 §4.1.2.2' });
    } else {
      addFinding(report, 'pass', 'RFC5280-4.1.2.2', 'Serial number is positive', 'Positive serial number.', { rfc: 'RFC 5280 §4.1.2.2' });
    }
    if (cert.serial.octets.length > 20) {
      addFinding(report, 'fail', 'RFC5280-4.1.2.2-LEN', 'Serial number exceeds 20 octets', `Serial encodes to ${cert.serial.octets.length} octets; conforming CAs MUST NOT use values longer than 20 octets.`, { rfc: 'RFC 5280 §4.1.2.2' });
    } else {
      addFinding(report, 'pass', 'RFC5280-4.1.2.2-LEN', 'Serial number is at most 20 octets', `${cert.serial.octets.length} octet(s).`, { rfc: 'RFC 5280 §4.1.2.2' });
    }

    // Signature algorithm consistency
    if (cert.sig.oid === cert.outerSig.oid && rawEqual(cert.sig.paramsRaw, cert.outerSig.paramsRaw)) {
      addFinding(report, 'pass', 'RFC5280-4.1.1.2', 'Signature algorithm fields match', 'tbsCertificate.signature equals Certificate.signatureAlgorithm.', { rfc: 'RFC 5280 §4.1.1.2, §4.1.2.3' });
    } else {
      addFinding(report, 'fail', 'RFC5280-4.1.1.2', 'Signature algorithm mismatch', `tbsCertificate.signature is ${cert.sig.name} (${cert.sig.oid}) but Certificate.signatureAlgorithm is ${cert.outerSig.name} (${cert.outerSig.oid}) (or parameters differ).`, { rfc: 'RFC 5280 §4.1.1.2, §4.1.2.3' });
    }
    if (cert.sigValue.unused !== 0) {
      addFinding(report, 'fail', 'RFC5280-4.1.1.3', 'Signature BIT STRING has unused bits', 'signatureValue is an octet-aligned BIT STRING; unused-bits count must be 0.', { rfc: 'RFC 5280 §4.1.1.3' });
    }
    if (cert.spki.parseError) {
      addFinding(report, 'fail', 'RFC5280-4.1.2.7', 'SubjectPublicKeyInfo key parameters malformed', cert.spki.parseError, { rfc: 'RFC 5280 §4.1.2.7' });
    }
    if (['1.3.101.110', '1.3.101.111'].includes(cert.spki.alg.oid)) {
      addFinding(report, 'warn', 'KEY-AGREEMENT', 'Key-agreement public key in certificate', 'X25519/X448 keys are for key agreement and cannot verify certificate or CRL signatures; this is only sensible for a leaf key with suitable keyUsage/EKU.', { rfc: 'RFC 8410 §4' });
    }
    if (/^ML-KEM/.test(cert.spki.alg.name)) {
      addFinding(report, 'warn', 'KEY-KEM', 'ML-KEM public key in certificate', 'ML-KEM is a key-encapsulation mechanism, not a signature algorithm; it cannot be used as a CA signing key.', {});
    }

    // Issuer / subject
    if (cert.issuer.empty) {
      addFinding(report, 'fail', 'RFC5280-4.1.2.4', 'Issuer DN is empty', 'The issuer field MUST contain a non-empty X.500 distinguished name.', { rfc: 'RFC 5280 §4.1.2.4' });
    } else {
      addFinding(report, 'pass', 'RFC5280-4.1.2.4', 'Issuer DN is non-empty', `${cert.issuer.attrs.length} attribute(s).`, { rfc: 'RFC 5280 §4.1.2.4' });
    }
    const selfIssued = rawEqual(cert.issuer.raw, cert.subject.raw);
    if (cert.subject.empty) {
      addFinding(report, 'info', 'RFC5280-4.1.2.6-EMPTY', 'Subject DN is empty', 'An empty subject is allowed only when SAN is present and critical (checked below).', { rfc: 'RFC 5280 §4.1.2.6, §4.2.1.6' });
    } else {
      addFinding(report, 'pass', 'RFC5280-4.1.2.6', 'Subject DN is non-empty', `${cert.subject.attrs.length} attribute(s).`, { rfc: 'RFC 5280 §4.1.2.6' });
    }
    // Check DN attribute encodings for country and email/DC
    for (const dn of [['issuer', cert.issuer], ['subject', cert.subject]]) {
      for (const attr of dn[1].attrs) {
        if (attr.oid === '2.5.4.6' && (attr.value.length !== 2 || !/^[A-Za-z]{2}$/.test(attr.value))) {
          addFinding(report, 'fail', 'RFC5280-4.1.2.4-C', `${dn[0]} countryName is not a 2-letter PrintableString`, `Value ${JSON.stringify(attr.value)} must be a PrintableString of exactly 2 characters.`, { rfc: 'RFC 5280 §4.1.2.4, Appendix A' });
        }
        if (attr.oid === '1.2.840.113549.1.9.1' && !/^[^@\s]+@[^@\s]+$/.test(attr.value)) {
          addFinding(report, 'warn', 'RFC5280-4.1.2.6-EMAIL', `${dn[0]} emailAddress looks malformed`, JSON.stringify(attr.value), { rfc: 'RFC 5280 §4.1.2.6' });
        }
      }
    }

    // Validity
    if (cert.validity.notBefore.date.getTime() > cert.validity.notAfter.date.getTime()) {
      addFinding(report, 'fail', 'RFC5280-4.1.2.5-ORDER', 'notBefore is later than notAfter', `${cert.validity.notBefore.iso} > ${cert.validity.notAfter.iso}.`, { rfc: 'RFC 5280 §4.1.2.5' });
    } else {
      addFinding(report, 'pass', 'RFC5280-4.1.2.5-ORDER', 'Validity ordering is correct', 'notBefore <= notAfter.', { rfc: 'RFC 5280 §4.1.2.5' });
    }
    for (const [label, t] of [['notBefore', cert.validity.notBefore], ['notAfter', cert.validity.notAfter]]) {
      if (t.year <= 2049 && t.tag !== 23) {
        addFinding(report, 'fail', 'RFC5280-4.1.2.5-ENC', `${label} uses GeneralizedTime before 2050`, `RFC 5280 requires UTCTime for dates through 2049 (got ${t.kind}).`, { rfc: 'RFC 5280 §4.1.2.5.1, §4.1.2.5.2' });
      } else if (t.year >= 2050 && t.tag !== 24) {
        addFinding(report, 'fail', 'RFC5280-4.1.2.5-ENC', `${label} uses UTCTime for 2050 or later`, `RFC 5280 requires GeneralizedTime for dates in 2050 or later (got ${t.kind}).`, { rfc: 'RFC 5280 §4.1.2.5.2' });
      } else {
        addFinding(report, 'pass', 'RFC5280-4.1.2.5-ENC', `${label} time encoding is valid`, `${t.kind} ${t.text}.`, { rfc: 'RFC 5280 §4.1.2.5' });
      }
    }
    const now = new Date();
    if (now < cert.validity.notBefore.date) {
      addFinding(report, 'info', 'STATUS-NOT-YET-VALID', 'Certificate is not yet valid (operational status)', `notBefore is ${cert.validity.notBefore.iso}. This is not an RFC conformance failure.`, {});
    } else if (now > cert.validity.notAfter.date) {
      addFinding(report, 'info', 'STATUS-EXPIRED', 'Certificate is expired (operational status)', `notAfter was ${cert.validity.notAfter.iso}. This is not an RFC conformance failure.`, {});
    }

    if (cert.extensions.length > 0 && cert.version < 2) {
      addFinding(report, 'fail', 'RFC5280-4.1.2.9-VERSION', 'Extensions present in non-v3 certificate', 'Extensions MUST only appear when version is v3.', { rfc: 'RFC 5280 §4.1.2.9' });
    }
    checkExtensions(report, cert.extensions, {
      profile: 'certificate',
      subjectEmpty: cert.subject.empty,
      selfIssued,
    });

    report.coverage = [
      'DER/BER structure and canonical encodings (lengths, integers, bit strings, OIDs, names, times)',
      'Certificate version, serial, algorithm consistency, issuer/subject, validity encoding',
      'Extensions: basicConstraints, keyUsage, EKU, SKI, AKI, SAN, IAN, AIA, SIA, CRLDP, freshestCRL, certificatePolicies, policyConstraints, policyMappings, inhibitAnyPolicy, nameConstraints, TLS feature, noCheck, proxyCertInfo, Netscape markers',
      'RFC 5280 criticality MUST/SHOULD rules and RFC 6818 explicitText updates',
    ];
    return finalizeReport(report);
  }

  // ---------------------------------------------------------------------------
  // CSR (PKCS#10 CertificationRequest) parsing and checks
  // ---------------------------------------------------------------------------

  function parseCsrDer(der) {
    const top = parseDer(der);
    const outer = parseSeq(top, 'CertificationRequest');
    if (outer.length !== 3) throw new DerError('CertificationRequest must have 3 fields (certificationRequestInfo, signatureAlgorithm, signature)');
    const info = parseSeq(outer[0], 'CertificationRequestInfo');
    if (info.length < 3) throw new DerError('CertificationRequestInfo must contain version, subject and subjectPKInfo');
    let index = 0;
    const version = parseIntegerNode(info[index++]);
    const subject = parseName(info[index++]);
    const spki = parseSpki(info[index++]);
    let attributesNode = null;
    if (index < info.length) {
      const f = info[index++];
      if (f.cls !== 2 || f.tag !== 0 || !f.constructed) throw new DerError('CertificationRequestInfo attributes must be [0] IMPLICIT SET OF Attribute');
      attributesNode = f;
    }
    if (index !== info.length) throw new DerError('unexpected trailing CertificationRequestInfo fields');
    let attrNodes = attributesNode ? (attributesNode.children || []) : [];
    // IMPLICIT Attributes places Attribute SEQUENCEs directly inside [0]; tolerate one explicit SET wrapper.
    if (attrNodes.length === 1 && attrNodes[0].cls === 0 && attrNodes[0].tag === 17 && attrNodes[0].constructed &&
        attrNodes[0].children && attrNodes[0].children.length > 0 && attrNodes[0].children.every((c) => c.cls === 0 && c.tag === 16)) {
      attrNodes = attrNodes[0].children;
    }
    const attributes = attrNodes.map((aNode, i) => {
      const a = parseSeq(aNode, `Attribute[${i}]`);
      if (a.length !== 2) throw new DerError(`Attribute[${i}] must have 2 fields (type OID, values SET)`);
      const type = parseOidNode(a[0], `Attribute[${i}] type OID`);
      expectNode(a[1], 0, 17, true, `Attribute[${i}] values SET`);
      return { type, name: oidName(type), values: a[1].children || [], raw: aNode.raw };
    });
    const outerSig = parseAlgorithm(outer[1]);
    const sigValue = parseBitStringNode(outer[2], false);
    return { version, subject, spki, attributes, outerSig, sigValue };
  }

  function checkCsrSignatureKey(report, csr) {
    const keyOid = csr.spki.alg.oid;
    const sigOid = csr.outerSig.oid;
    const keyName = OID_NAMES[keyOid] || keyOid;
    const sigName = OID_NAMES[sigOid] || sigOid;
    let expected = null;
    if (keyOid === '1.2.840.113549.1.1.1' || keyOid === '1.2.840.113549.1.1.10') {
      if (!sigOid.startsWith('1.2.840.113549.1.1.') || sigOid === '1.2.840.113549.1.1.1') expected = 'RSA signature algorithm (e.g. sha256WithRSAEncryption or RSASSA-PSS)';
    } else if (keyOid === '1.2.840.10045.2.1') {
      if (!sigOid.startsWith('1.2.840.10045.4.')) expected = 'ECDSA signature algorithm';
    } else if (keyOid === '1.3.101.112' && sigOid !== '1.3.101.112') expected = 'Ed25519';
    else if (keyOid === '1.3.101.113' && sigOid !== '1.3.101.113') expected = 'Ed448';
    else if (/^ML-DSA-/.test(keyName) && sigOid !== keyOid) expected = keyName;
    else if (/^SLH-DSA-/.test(keyName) && sigOid !== keyOid) expected = keyName;
    if (expected) addFinding(report, 'warn', 'CSR-SIG-KEY', 'Signature algorithm does not match the public key type', `Public key is ${keyName}; signatureAlgorithm is ${sigName} (${sigOid}), but ${expected} is expected. Signature verification is not performed by this checker.`, { rfc: 'RFC 2986 §4; RFC 3279; RFC 8410' });
    else if (keyOid !== '1.3.101.110' && keyOid !== '1.3.101.111' && !/^ML-KEM/.test(keyName)) addFinding(report, 'pass', 'CSR-SIG-KEY', 'Signature algorithm is consistent with the public key type', `${keyName} with ${sigName}.`, { rfc: 'RFC 2986 §4' });
  }

  function checkCsr(input) {
    const report = createReport('csr', 'PKCS#10 certificate signing request (CSR)');
    report.limitations = [
      'Static PKCS#10 structure and requested-extension checks only. No cryptographic signature verification, proof of possession, issuing-CA policy evaluation, or certificate issuance is performed.',
      'Extensions in a CSR are requests: the issuing CA decides the final certificate. Requested extensions are checked against RFC 5280 profile rules where applicable, but absence of CA-supplied extensions such as AKI or SKI is not treated as a CSR failure.',
      'Only PKCS#10 CertificationRequest PEM labels and raw DER are supported; encrypted/legacy CSR formats and PEM text outside the base64 block are not checked.',
    ];
    let parsedInput;
    try { parsedInput = parsePemOrDer(input); }
    catch (err) {
      addFinding(report, 'fail', 'INPUT-PARSE', 'Input could not be decoded', err.message, { rfc: 'RFC 2986 §4 (PKCS#10)' });
      return finalizeReport(report);
    }
    if (parsedInput.kind === 'certificate' || parsedInput.kind === 'crl') {
      addFinding(report, 'fail', 'INPUT-KIND', 'Input is not a PKCS#10 CSR', `The PEM block is a ${parsedInput.kind}; choose the matching input type or use auto-detect.`, { rfc: 'RFC 2986 §4' });
      return finalizeReport(report);
    }
    if (parsedInput.extraCsrs) addFinding(report, 'info', 'INPUT-MULTI', 'Multiple PEM CSRs found', `Only the first CSR is checked; ${parsedInput.extraCsrs} additional CSR block(s) were ignored.`, {});
    let csr;
    try { csr = parseCsrDer(parsedInput.der); }
    catch (err) {
      addFinding(report, 'fail', 'CSR-DER', 'CSR DER could not be parsed', err.message, { rfc: 'RFC 2986 §4; ITU-T X.690 DER' });
      return finalizeReport(report);
    }

    addOverview(report, 'Input format', parsedInput.format.toUpperCase());
    addOverview(report, 'PKCS#10 version', csr.version.value === 0n ? 'v1 (integer 0)' : `integer ${csr.version.value.toString()}`);
    addOverview(report, 'Subject', csr.subject.text || '(empty)');
    addOverview(report, 'Signature algorithm', `${csr.outerSig.name} (${csr.outerSig.oid})`);
    addOverview(report, 'Public key', `${csr.spki.alg.name} (${csr.spki.alg.oid}) ${csr.spki.details}`);
    addOverview(report, 'Attributes', csr.attributes.length ? csr.attributes.map((a) => `${a.name} (${a.type})`).join(', ') : '(none)');

    addFinding(report, 'pass', 'CSR-STRUCT', 'PKCS#10 CertificationRequest parsed', `${csr.attributes.length} attribute(s), signature algorithm and subject public key decoded.`, { rfc: 'RFC 2986 §4' });

    // Version
    if (csr.version.negative || csr.version.value !== 0n) {
      addFinding(report, 'fail', 'CSR-VERSION', 'CSR version is not v1 (0)', `PKCS#10 CertificationRequestInfo version MUST be 0 (v1); got ${csr.version.value.toString()}.`, { rfc: 'RFC 2986 §4.1' });
    } else {
      addFinding(report, 'pass', 'CSR-VERSION-VAL', 'CSR version is v1 (0)', 'Version matches PKCS#10.', { rfc: 'RFC 2986 §4.1' });
    }

    // Signature algorithm and signature BIT STRING
    if (csr.sigValue.unused !== 0) addFinding(report, 'fail', 'CSR-SIG-BITS', 'CSR signature BIT STRING has unused bits', 'The signature is an octet-aligned BIT STRING; unused-bits count must be 0.', { rfc: 'RFC 2986 §4; ITU-T X.690 §8.6' });
    else addFinding(report, 'pass', 'CSR-SIG-BITS', 'CSR signature BIT STRING is octet-aligned', `Unused bits: 0; ${csr.sigValue.data.length} signature octet(s).`, { rfc: 'RFC 2986 §4' });
    if (csr.sigValue.data.length === 0) addFinding(report, 'fail', 'CSR-SIG-EMPTY', 'CSR signature is empty', 'The signature field must contain the signature value.', { rfc: 'RFC 2986 §4' });
    checkCsrSignatureKey(report, csr);

    // Subject public key info
    addFinding(report, 'pass', 'CSR-SPKI', 'SubjectPublicKeyInfo decoded', `${csr.spki.alg.name} (${csr.spki.alg.oid}) ${csr.spki.details}`, { rfc: 'RFC 2986 §4.1; RFC 5280 §4.1.2.7' });
    if (csr.spki.parseError) addFinding(report, 'fail', 'CSR-SPKI-ERR', 'SubjectPublicKeyInfo key parameters malformed', csr.spki.parseError, { rfc: 'RFC 5280 §4.1.2.7' });
    if (['1.3.101.110', '1.3.101.111'].includes(csr.spki.alg.oid)) addFinding(report, 'warn', 'KEY-AGREEMENT', 'Key-agreement public key in CSR', 'X25519/X448 keys are for key agreement and cannot produce a verifiable PKCS#10 signature; use a signing key.', { rfc: 'RFC 8410 §4' });
    if (/^ML-KEM/.test(csr.spki.alg.name)) addFinding(report, 'warn', 'KEY-KEM', 'ML-KEM public key in CSR', 'ML-KEM is a key-encapsulation mechanism, not a signature algorithm; it cannot sign a certification request.', {});

    // Subject DN
    if (csr.subject.empty) {
      addFinding(report, 'info', 'CSR-SUBJECT-EMPTY', 'Subject DN is empty', 'An empty subject may be requested; the final certificate then requires a critical subjectAltName (checked below).', { rfc: 'RFC 5280 §4.1.2.6, §4.2.1.6' });
    } else {
      addFinding(report, 'pass', 'CSR-SUBJECT', 'Subject DN is non-empty', `${csr.subject.attrs.length} attribute(s).`, { rfc: 'RFC 5280 §4.1.2.6' });
    }
    for (const attr of csr.subject.attrs) {
      if (attr.oid === '2.5.4.6' && (attr.value.length !== 2 || !/^[A-Za-z]{2}$/.test(attr.value))) {
        addFinding(report, 'fail', 'RFC5280-4.1.2.4-C', 'subject countryName is not a 2-letter PrintableString', `Value ${JSON.stringify(attr.value)} must be a PrintableString of exactly 2 characters.`, { rfc: 'RFC 5280 §4.1.2.4, Appendix A' });
      }
      if (attr.oid === '1.2.840.113549.1.9.1' && !/^[^@\s]+@[^@\s]+$/.test(attr.value)) {
        addFinding(report, 'warn', 'RFC5280-4.1.2.6-EMAIL', 'subject emailAddress looks malformed', JSON.stringify(attr.value), { rfc: 'RFC 5280 §4.1.2.6' });
      }
    }

    // Attributes (PKCS#9)
    let requestedExtensions = null;
    let extReqSeen = false;
    const seenAttrTypes = new Set();
    for (const attr of csr.attributes) {
      if (seenAttrTypes.has(attr.type)) addFinding(report, 'warn', 'CSR-ATTR-DUP', `Duplicate CSR attribute ${attr.name}`, `Attribute ${attr.type} appears more than once; some CAs accept only one instance.`, { rfc: 'RFC 2986 §4.1; RFC 2985' });
      seenAttrTypes.add(attr.type);
      if (attr.type === '1.2.840.113549.1.9.14') {
        if (extReqSeen) { addFinding(report, 'fail', 'CSR-EXTREQ-DUP', 'Duplicate extensionRequest attribute', 'A CSR should contain only one extensionRequest attribute.', { rfc: 'RFC 2985 §5.4.2' }); continue; }
        extReqSeen = true;
        if (attr.values.length !== 1) { addFinding(report, 'fail', 'CSR-EXTREQ-STRUCT', 'extensionRequest values must contain one Extensions SEQUENCE', `Got ${attr.values.length} value(s) in the attribute SET.`, { rfc: 'RFC 2985 §5.4.2; RFC 5280 §4.2' }); continue; }
        try {
          requestedExtensions = parseExtensionsSequence(attr.values[0]);
        } catch (err) {
          addFinding(report, 'fail', 'CSR-EXTREQ-STRUCT', 'extensionRequest value could not be parsed', err.message, { rfc: 'RFC 2985 §5.4.2; RFC 5280 §4.2' });
        }
      } else if (attr.type === '1.2.840.113549.1.9.7') {
        if (attr.values.length !== 1 || !isStringNode(attr.values[0])) addFinding(report, 'fail', 'CSR-ATTR-CHALLENGE', 'challengePassword attribute is malformed', 'challengePassword must contain one DirectoryString value.', { rfc: 'RFC 2985 §5.4.1' });
        else {
          try { decodeStringContent(attr.values[0]); addFinding(report, 'info', 'CSR-CHALLENGE', 'challengePassword attribute present', 'A challenge password is included; its value is not displayed or evaluated.', { rfc: 'RFC 2985 §5.4.1' }); }
          catch (err) { addFinding(report, 'fail', 'CSR-ATTR-CHALLENGE', 'challengePassword value is not a valid string', err.message, { rfc: 'RFC 2985 §5.4.1' }); }
        }
      } else if (attr.type === '1.2.840.113549.1.9.2') {
        if (attr.values.length === 0) addFinding(report, 'fail', 'CSR-ATTR-UNSTRUCTURED', 'unstructuredName attribute has no values', 'Provide at least one DirectoryString value.', { rfc: 'RFC 2985 §5.4.1' });
        else {
          try {
            for (const v of attr.values) { if (!isStringNode(v)) throw new DerError('unstructuredName value is not a string type'); decodeStringContent(v); }
            addFinding(report, 'pass', 'CSR-ATTR-UNSTRUCTURED', 'unstructuredName attribute decoded', `${attr.values.length} value(s).`, { rfc: 'RFC 2985 §5.4.1' });
          } catch (err) { addFinding(report, 'fail', 'CSR-ATTR-UNSTRUCTURED', 'unstructuredName attribute is malformed', err.message, { rfc: 'RFC 2985 §5.4.1' }); }
        }
      } else {
        addFinding(report, 'info', 'CSR-ATTR-UNKNOWN', `Unrecognised CSR attribute ${attr.name}`, `Attribute ${attr.type} with ${attr.values.length} value(s) is not checked.`, { rfc: 'RFC 2986 §4.1' });
      }
    }
    if (csr.attributes.length === 0) addFinding(report, 'info', 'CSR-NO-ATTRIBUTES', 'CSR has no attributes', 'No extensionRequest or other PKCS#9 attributes are present.', { rfc: 'RFC 2986 §4.1' });

    if (requestedExtensions) {
      addOverview(report, 'Requested extensions', requestedExtensions.map((e) => `${e.name}${e.critical ? ' [critical]' : ''}`).join(', '));
      checkExtensions(report, requestedExtensions, { profile: 'csr', subjectEmpty: csr.subject.empty, selfIssued: false });
    } else if (!extReqSeen) {
      addFinding(report, 'info', 'CSR-EXT-ABSENT', 'No extensionRequest attribute', 'No certificate extensions are requested; the issuing CA will apply its own profile.', { rfc: 'RFC 2985 §5.4.2' });
    }

    report.coverage = [
      'PKCS#10 CertificationRequest structure: version, subject, SubjectPublicKeyInfo, attributes, signatureAlgorithm and signature BIT STRING',
      'PKCS#9 attributes: extensionRequest (requested extensions), challengePassword, unstructuredName; unknown attributes noted',
      'Requested extension syntax and criticality/value rules shared with the X.509 certificate checker (basicConstraints, keyUsage, EKU, SKI, AKI, SAN, AIA/SIA, CRLDP, certificatePolicies, nameConstraints, TLS feature, noCheck, proxyCertInfo and related rules)',
      'Subject DN attributes (countryName, emailAddress) and public-key/signature-algorithm consistency',
    ];
    return finalizeReport(report);
  }

  function basicConstraintsCritical(ext) {
    return !!(ext && ext.critical);
  }

  function rawEqual(a, b) {
    if (a === b) return true;
    if (a === null || b === null || a === undefined || b === undefined) return a === b;
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
  }

  function describeGeneralName(n) {
    switch (n.type) {
      case 'dNSName': return `DNS:${n.value}`;
      case 'rfc822Name': return `email:${n.value}`;
      case 'uniformResourceIdentifier': return `URI:${n.value}`;
      case 'iPAddress': return `IP:${formatIp(n.value)}`;
      case 'directoryName': return `dirName:${n.value}`;
      case 'registeredID': return `RID:${n.value}`;
      case 'otherName': return `otherName:${n.oidName}(${n.oid})=${n.valueText}`;
      default: return `${n.type}:${n.value}`;
    }
  }

  function formatIp(bytes) {
    if (bytes.length === 4) return Array.from(bytes).join('.');
    if (bytes.length === 16) {
      const groups = [];
      for (let i = 0; i < 16; i += 2) groups.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
      return groups.join(':');
    }
    return toHex(bytes);
  }

  function describeDistributionPoint(p) {
    const parts = [];
    if (p.distributionPoint) {
      parts.push(p.distributionPoint.kind === 'fullName' ? p.distributionPoint.names.map(describeGeneralName).join(', ') : `nameRelativeToCRLIssuer(${p.distributionPoint.value})`);
    }
    if (p.reasons && p.reasons.length) parts.push(`reasons=${p.reasons.join(',')}`);
    if (p.cRLIssuer) parts.push(`cRLIssuer=${p.cRLIssuer.map(describeGeneralName).join(', ')}`);
    return parts.join('; ') || '(empty DistributionPoint)';
  }

  function describeNameConstraints(nc) {
    const fmt = (list) => list ? list.map((st) => describeGeneralName(st.base)).join(', ') : '';
    return [nc.permitted ? `permitted=[${fmt(nc.permitted)}]` : '', nc.excluded ? `excluded=[${fmt(nc.excluded)}]` : ''].filter(Boolean).join('; ');
  }

  function validDnsName(value, allowWildcard = true) {
    if (typeof value !== 'string' || value.length === 0 || value.length > 253) return false;
    let name = value;
    if (allowWildcard && name.startsWith('*.')) name = name.slice(2);
    if (name.length === 0 || name.includes('*')) return false;
    const labels = name.split('.');
    if (labels.some((l) => l.length === 0 || l.length > 63)) return false;
    return labels.every((l) => /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(l));
  }

  function validIp(value) {
    const v = value.trim();
    const v4 = v.split('.');
    if (v4.length === 4 && v4.every((x) => /^(0|[1-9]\d{0,2})$/.test(x) && Number(x) <= 255)) return { family: 4, canonical: v4.map(Number).join('.') };
    if (v.includes(':') && /^[0-9A-Fa-f:.]+$/.test(v)) {
      try {
        const u = new URL(`http://[${v}]/`);
        return { family: 6, canonical: u.hostname.replace(/^\[|\]$/g, '') };
      } catch (_) { /* fallthrough */ }
    }
    return null;
  }

  function validMailbox(value) {
    if (typeof value !== 'string' || /\s/.test(value)) return false;
    const at = value.lastIndexOf('@');
    if (at <= 0 || at === value.length - 1) return false;
    const local = value.slice(0, at);
    const domain = value.slice(at + 1);
    if (local.length > 64 || !/^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$/.test(local) || local.startsWith('.') || local.endsWith('.') || local.includes('..')) return false;
    return validDnsName(domain, false);
  }

  function validUri(value) {
    if (typeof value !== 'string' || value.length === 0 || /\s/.test(value)) return false;
    if (!/^[A-Za-z][A-Za-z0-9+.-]*:/.test(value)) return false;
    return true;
  }

  function checkUriValue(report, value, label, rfcRef) {
    if (!validUri(value)) addFinding(report, 'fail', `${label}-URI`, `${label} is not a valid absolute URI`, `Value ${JSON.stringify(value)} must be an IA5String URI with a scheme (RFC 3986 syntax).`, { rfc: rfcRef });
  }

  function checkGeneralNamesValues(report, names, label, rfcRef) {
    for (const n of names) checkGeneralNameValue(report, n, label, rfcRef);
  }

  function checkGeneralNameValue(report, n, label, rfcRef) {
    if (n.type === 'dNSName') {
      if (!validDnsName(n.value)) {
        const wildcard = n.value.startsWith('*.');
        const rest = wildcard ? n.value.slice(2) : n.value;
        if (wildcard && validDnsName(rest, false)) addFinding(report, 'info', 'TLS-WILDCARD', `${label} contains wildcard DNS name`, `${n.value}: a wildcard is a TLS/application convention (RFC 9525), not RFC 5280 dNSName syntax; prefer explicit names unless required.`, { rfc: 'RFC 9525 (TLS profile)' });
        else addFinding(report, 'fail', `${label}-DNS`, `${label} has invalid dNSName`, `${JSON.stringify(n.value)} is not a valid preferred DNS name (labels 1..63, total <=253, no scheme/port/spaces).`, { rfc: rfcRef });
      }
    } else if (n.type === 'iPAddress') {
      if (n.value.length !== 4 && n.value.length !== 16) addFinding(report, 'fail', `${label}-IP`, `${label} iPAddress has invalid length`, `Must be exactly 4 octets (IPv4) or 16 octets (IPv6); got ${n.value.length}.`, { rfc: rfcRef });
      else addFinding(report, 'pass', `${label}-IP`, `${label} IP address length valid`, formatIp(n.value), { rfc: rfcRef });
    } else if (n.type === 'rfc822Name') {
      if (!validMailbox(n.value)) addFinding(report, 'fail', `${label}-EMAIL`, `${label} rfc822Name is not a bare Mailbox`, `${JSON.stringify(n.value)} must be "local-part@domain" with no phrase, comments or angle brackets.`, { rfc: rfcRef });
    } else if (n.type === 'uniformResourceIdentifier') {
      if (!validUri(n.value)) addFinding(report, 'fail', `${label}-URI`, `${label} URI is invalid`, `${JSON.stringify(n.value)} must be an absolute URI in an IA5String.`, { rfc: rfcRef });
    } else if (n.type === 'registeredID') {
      if (!isOid(n.value)) addFinding(report, 'fail', `${label}-RID`, `${label} registeredID is not an OID`, n.value, { rfc: rfcRef });
    } else if (n.type === 'directoryName') {
      if (!n.value || n.value.length === 0) addFinding(report, 'fail', `${label}-DIRNAME`, `${label} directoryName is empty`, 'directoryName must contain an X.500 Name.', { rfc: rfcRef });
    } else if (n.type === 'otherName') {
      if (!isOid(n.oid) || n.oid.split('.').length < 2) addFinding(report, 'fail', `${label}-OTHERN`, `${label} otherName type-id is invalid`, n.oid, { rfc: rfcRef });
    }
  }

  // RFC 5280 §4.2.1.10 defines constraint-specific syntax for DNS, URI and email.
  // In particular these are not ordinary SAN values: URI/email constraints may
  // start with a dot, and an email constraint may be a bare host or domain.
  function checkNameConstraintBase(report, n, kind) {
    const label = `nameConstraints ${kind}`;
    const rfc = 'RFC 5280 §4.2.1.10';
    const value = n.value;
    if (n.type === 'dNSName') {
      if (validDnsName(value, false)) {
        addFinding(report, 'pass', 'RFC5280-4.2.1.10-DNS', `${label} DNS name valid`, `${value}: satisfies this name and any name formed by adding labels to its left.`, { rfc });
      } else if (value.startsWith('.') && validDnsName(value.slice(1), false)) {
        addFinding(report, 'warn', 'RFC5280-4.2.1.10-DNS-DOT', `${label} DNS name uses a leading dot`, `${value}: OpenSSL accepts this shorthand, but RFC 5280 expresses DNS constraints without a leading dot. Use ${value.slice(1)} to constrain that domain and its subdomains; the leading-dot convention is specified for URI and email constraints.`, { rfc, remediation: `Use DNS:${value.slice(1)} instead of DNS:${value}.` });
      } else {
        addFinding(report, 'fail', 'RFC5280-4.2.1.10-DNS', `${label} DNS name is invalid`, `${JSON.stringify(value)} is not a valid DNS constraint (labels 1..63, total <=253, no scheme/port/spaces).`, { rfc });
      }
    } else if (n.type === 'uniformResourceIdentifier') {
      if (validDnsName(value, false)) {
        addFinding(report, 'pass', 'RFC5280-4.2.1.10-URI', `${label} URI host constraint valid`, `${value}: constrains the URI host to exactly this host.`, { rfc });
      } else if (value.startsWith('.') && validDnsName(value.slice(1), false)) {
        addFinding(report, 'pass', 'RFC5280-4.2.1.10-URI', `${label} URI domain constraint valid`, `${value}: constrains the URI host to this domain and its subdomains (not the bare domain).`, { rfc });
      } else {
        addFinding(report, 'fail', 'RFC5280-4.2.1.10-URI', `${label} URI constraint is invalid`, `${JSON.stringify(value)}: RFC 5280 requires a fully qualified host name (host.example.com) or a domain beginning with a dot (.example.com), not a full URI, scheme, port or path.`, { rfc });
      }
    } else if (n.type === 'rfc822Name') {
      if (value.startsWith('.') && validDnsName(value.slice(1), false)) {
        addFinding(report, 'pass', 'RFC5280-4.2.1.10-EMAIL', `${label} email domain constraint valid`, `${value}: constrains mailboxes to this domain (any host in the domain).`, { rfc });
      } else if (value.includes('@') && validMailbox(value)) {
        addFinding(report, 'pass', 'RFC5280-4.2.1.10-EMAIL', `${label} email mailbox constraint valid`, `${value}: constrains this exact mailbox.`, { rfc });
      } else if (validDnsName(value, false)) {
        addFinding(report, 'pass', 'RFC5280-4.2.1.10-EMAIL', `${label} email host constraint valid`, `${value}: constrains mailboxes to this exact host.`, { rfc });
      } else {
        addFinding(report, 'fail', 'RFC5280-4.2.1.10-EMAIL', `${label} email constraint is invalid`, `${JSON.stringify(value)}: use a mailbox (user@example.com), a host (host.example.com), or a domain beginning with a dot (.example.com).`, { rfc });
      }
    }
  }

  // ---------------------------------------------------------------------------
  // CRL checks
  // ---------------------------------------------------------------------------

  function parseCrlDer(der) {
    const top = parseDer(der);
    const outer = parseSeq(top, 'CertificateList');
    if (outer.length !== 3) throw new DerError('CertificateList must have 3 fields');
    const tbsNode = outer[0];
    const fields = parseSeq(tbsNode, 'TBSCertList');
    let index = 0;
    let version = null;
    if (fields[index] && fields[index].cls === 0 && fields[index].tag === 2) {
      const iv = parseIntegerNode(fields[index++]);
      version = Number(iv.value);
    }
    if (fields.length - index < 3) throw new DerError('TBSCertList has too few fields');
    const sig = parseAlgorithm(fields[index++]);
    const issuer = parseName(fields[index++]);
    const thisUpdate = parseTimeNode(fields[index++]);
    let nextUpdate = null;
    if (fields[index] && (fields[index].cls === 0 && (fields[index].tag === 23 || fields[index].tag === 24))) {
      nextUpdate = parseTimeNode(fields[index++]);
    }
    let revoked = null;
    if (fields[index] && fields[index].cls === 0 && fields[index].tag === 16) {
      revoked = parseSeq(fields[index++], 'revokedCertificates');
      if (revoked.length === 0) throw new DerError('revokedCertificates sequence is present but empty; it must be absent when there are no revocations');
    }
    let crlExtensionsNode = null;
    if (fields[index] && fields[index].cls === 2 && fields[index].tag === 0) {
      crlExtensionsNode = fields[index++];
    }
    if (index !== fields.length) throw new DerError('unexpected trailing TBSCertList fields');
    let crlExtensions = [];
    if (crlExtensionsNode) {
      if (!crlExtensionsNode.constructed || !crlExtensionsNode.children || crlExtensionsNode.children.length !== 1) throw new DerError('crlExtensions [0] must be EXPLICIT wrapper around Extensions');
      const extSeq = parseSeq(crlExtensionsNode.children[0], 'Extensions');
      if (extSeq.length === 0) throw new DerError('crlExtensions is empty');
      crlExtensions = extSeq.map(parseExtension);
    }
    const revokedEntries = revoked ? revoked.map((entryNode) => {
      const e = parseSeq(entryNode, 'revokedCertificate entry');
      if (e.length < 2 || e.length > 3) throw new DerError('revokedCertificate entry must have 2 or 3 fields');
      const serial = parseIntegerNode(e[0]);
      const revocationDate = parseTimeNode(e[1]);
      const entryExtensions = e[2] ? parseExtensionsSequence(e[2]) : [];
      return { serial, revocationDate, extensions: entryExtensions };
    }) : [];
    const outerSig = parseAlgorithm(outer[1]);
    const sigValue = parseBitStringNode(outer[2], false);
    return { version, sig, issuer, thisUpdate, nextUpdate, revokedEntries, crlExtensions, outerSig, sigValue };
  }

  function parseExtensionsSequence(node) {
    const extSeq = parseSeq(node, 'Extensions');
    if (extSeq.length === 0) throw new DerError('Extensions must contain at least one Extension');
    return extSeq.map(parseExtension);
  }

  function checkCrl(input) {
    const report = createReport('crl', 'X.509 CRL');
    report.limitations = [
      'Static structural and CRL-extension checks only. No cryptographic signature verification, issuer-certificate matching, revocation database validation, delta/base CRL combination, or scope analysis is performed.',
      'Unknown CRL extensions are reported as warnings when marked critical and informational otherwise; relying parties that do not recognise a critical CRL extension MUST NOT use the CRL.',
    ];
    let parsedInput;
    try { parsedInput = parsePemOrDer(input); }
    catch (err) {
      addFinding(report, 'fail', 'INPUT-PARSE', 'Input could not be decoded', err.message, { rfc: 'RFC 5280 §5.1' });
      return finalizeReport(report);
    }
    if (parsedInput.kind === 'certificate' || parsedInput.kind === 'csr') {
      addFinding(report, 'fail', 'INPUT-KIND', 'Input is not an X.509 CRL', `The PEM block is a ${parsedInput.kind}; choose the matching input type or use auto-detect.`, { rfc: 'RFC 5280 §5.1' });
      return finalizeReport(report);
    }
    if (parsedInput.extraCrls) addFinding(report, 'info', 'INPUT-MULTI', 'Multiple PEM CRLs found', `Only the first CRL is checked; ${parsedInput.extraCrls} additional CRL block(s) were ignored.`, {});
    if (parsedInput.extraCertificates) addFinding(report, 'info', 'INPUT-MULTI', 'PEM block selection', 'Parsed a CRL; extra certificate blocks were ignored.', {});
    let crl;
    try { crl = parseCrlDer(parsedInput.der); }
    catch (err) {
      addFinding(report, 'fail', 'CRL-DER', 'CRL DER could not be parsed', err.message, { rfc: 'RFC 5280 §5.1; ITU-T X.690 DER' });
      return finalizeReport(report);
    }
    addOverview(report, 'Input format', parsedInput.format.toUpperCase());
    addOverview(report, 'Version', crl.version === null ? 'v1 (omitted)' : crl.version === 1 ? 'v2' : `integer ${crl.version}`);
    addOverview(report, 'Signature algorithm', `${crl.outerSig.name} (${crl.outerSig.oid})`);
    addOverview(report, 'Issuer', crl.issuer.text || '(empty)');
    addOverview(report, 'This update', `${crl.thisUpdate.iso} (${crl.thisUpdate.kind})`);
    addOverview(report, 'Next update', crl.nextUpdate ? `${crl.nextUpdate.iso} (${crl.nextUpdate.kind})` : '(absent)');
    addOverview(report, 'Revoked certificates listed', String(crl.revokedEntries.length));
    addOverview(report, 'CRL extensions', crl.crlExtensions.length ? crl.crlExtensions.map((e) => `${e.name}${e.critical ? ' [critical]' : ''}`).join(', ') : '(none)');

    // Version
    if (crl.version === null) {
      if (crl.crlExtensions.length || crl.revokedEntries.some((e) => e.extensions.length)) {
        addFinding(report, 'fail', 'RFC5280-5.1.2.1', 'v1 CRL contains extensions', 'If extensions are used, version MUST be present and MUST specify v2 (integer value 1).', { rfc: 'RFC 5280 §5.1.2.1' });
      } else {
        addFinding(report, 'warn', 'RFC5280-5.1.2.1-V1', 'CRL is version 1 (no extensions)', 'RFC 5280 requires conforming CRL issuers to include AKI and CRL Number extensions in all CRLs; these require version 2. A v1 CRL cannot meet that requirement.', { rfc: 'RFC 5280 §5.1.2, §5.1.2.1' });
      }
    } else if (crl.version !== 1) {
      addFinding(report, 'fail', 'RFC5280-5.1.2.1', 'Invalid CRL version value', `CRL version MUST be v1 (absent/0) or v2 (integer 1); got ${crl.version}.`, { rfc: 'RFC 5280 §5.1.2.1' });
    } else {
      addFinding(report, 'pass', 'RFC5280-5.1.2.1', 'CRL version is v2', 'Extensions are permitted only in v2 (integer value 1).', { rfc: 'RFC 5280 §5.1.2.1' });
    }

    // Algorithm consistency / signature
    if (crl.sig.oid === crl.outerSig.oid && rawEqual(crl.sig.paramsRaw, crl.outerSig.paramsRaw)) addFinding(report, 'pass', 'RFC5280-5.1.1.2', 'Signature algorithm fields match', 'tbsCertList.signature equals CertificateList.signatureAlgorithm.', { rfc: 'RFC 5280 §5.1.1.2, §5.1.2.2' });
    else addFinding(report, 'fail', 'RFC5280-5.1.1.2', 'Signature algorithm mismatch', `tbsCertList.signature is ${crl.sig.name} but CertificateList.signatureAlgorithm is ${crl.outerSig.name}.`, { rfc: 'RFC 5280 §5.1.1.2, §5.1.2.2' });
    if (crl.sigValue.unused !== 0) addFinding(report, 'fail', 'RFC5280-5.1.1.3', 'Signature BIT STRING has unused bits', 'signatureValue must be octet-aligned (unused bits = 0).', { rfc: 'RFC 5280 §5.1.1.3' });

    // Issuer / times
    if (crl.issuer.empty) addFinding(report, 'fail', 'RFC5280-5.1.2.3', 'CRL issuer DN is empty', 'Issuer MUST contain a non-empty X.500 distinguished name.', { rfc: 'RFC 5280 §5.1.2.3' });
    else addFinding(report, 'pass', 'RFC5280-5.1.2.3', 'CRL issuer DN is non-empty', `${crl.issuer.attrs.length} attribute(s).`, { rfc: 'RFC 5280 §5.1.2.3' });
    if (!crl.nextUpdate) addFinding(report, 'fail', 'RFC5280-5.1.2.5', 'nextUpdate is absent', 'Conforming CRL issuers MUST include the nextUpdate field in all CRLs.', { rfc: 'RFC 5280 §5.1.2.5' });
    else if (crl.nextUpdate.date.getTime() < crl.thisUpdate.date.getTime()) addFinding(report, 'fail', 'RFC5280-5.1.2.5-ORDER', 'nextUpdate is earlier than thisUpdate', `${crl.nextUpdate.iso} < ${crl.thisUpdate.iso}.`, { rfc: 'RFC 5280 §5.1.2.4, §5.1.2.5' });
    for (const [label, t] of [['thisUpdate', crl.thisUpdate], ['nextUpdate', crl.nextUpdate]]) {
      if (!t) continue;
      if (t.year <= 2049 && t.tag !== 23) addFinding(report, 'fail', 'RFC5280-5.1.2.4-ENC', `${label} uses GeneralizedTime before 2050`, 'CRL issuers MUST encode dates through 2049 as UTCTime.', { rfc: 'RFC 5280 §5.1.2.4, §5.1.2.5' });
      else if (t.year >= 2050 && t.tag !== 24) addFinding(report, 'fail', 'RFC5280-5.1.2.4-ENC', `${label} uses UTCTime for 2050 or later`, 'CRL issuers MUST encode dates in 2050 or later as GeneralizedTime.', { rfc: 'RFC 5280 §5.1.2.4, §5.1.2.5' });
      else addFinding(report, 'pass', 'RFC5280-5.1.2.4-ENC', `${label} time encoding is valid`, `${t.kind} ${t.text}.`, { rfc: 'RFC 5280 §5.1.2.4, §5.1.2.5' });
    }
    const now = new Date();
    if (crl.nextUpdate && now > crl.nextUpdate.date) addFinding(report, 'info', 'STATUS-CRL-STALE', 'CRL nextUpdate is in the past (operational status)', `nextUpdate was ${crl.nextUpdate.iso}. This is not an RFC conformance failure.`, {});
    if (crl.revokedEntries.length === 0) addFinding(report, 'pass', 'RFC5280-5.1.2.6', 'No revoked certificates listed', 'When none are revoked, the revokedCertificates list is absent.', { rfc: 'RFC 5280 §5.1.2.6' });

    // Parse CRL extensions
    const extByOid = new Map();
    const dup = new Set();
    for (const ext of crl.crlExtensions) { if (extByOid.has(ext.oid)) dup.add(ext.oid); else extByOid.set(ext.oid, ext); }
    for (const oid of dup) addFinding(report, 'fail', 'RFC5280-5.2-DUP', `Duplicate CRL extension ${oidName(oid)}`, 'Each extension should appear at most once.', { rfc: 'RFC 5280 §5.2' });
    const akiExt = extByOid.get('2.5.29.35');
    if (!akiExt) addFinding(report, 'fail', 'RFC5280-5.2.1', 'CRL lacks authorityKeyIdentifier extension', 'Conforming CRL issuers MUST include AKI using the key identifier method in all CRLs. OpenSSL 4.0+ omits it unless crl_extensions adds authorityKeyIdentifier = keyid:always.', { rfc: 'RFC 5280 §5.2.1' });
    else {
      if (akiExt.critical) addFinding(report, 'fail', 'RFC5280-5.2.1-CRIT', 'CRL AKI is critical', 'AKI must be non-critical (syntax defined in §4.2.1.1; conforming CAs MUST mark it non-critical).', { rfc: 'RFC 5280 §5.2.1, §4.2.1.1' });
      else {
        try {
          const aki = parseAuthorityKeyIdentifier(akiExt.inner);
          if (!aki.keyIdentifier) addFinding(report, 'fail', 'RFC5280-5.2.1-KEYID', 'CRL AKI lacks keyIdentifier', 'Conforming CRL issuers MUST use the key identifier method and include it in all CRLs.', { rfc: 'RFC 5280 §5.2.1' });
          else addFinding(report, 'pass', 'RFC5280-5.2.1', 'CRL AKI keyIdentifier present', toHex(aki.keyIdentifier), { rfc: 'RFC 5280 §5.2.1' });
          if (!!aki.authorityCertIssuer !== !!aki.authorityCertSerialNumber) addFinding(report, 'fail', 'RFC5280-5.2.1-PAIR', 'CRL AKI issuer and serial not paired', 'authorityCertIssuer and authorityCertSerialNumber MUST be used together.', { rfc: 'RFC 5280 §4.2.1.1, §5.2.1' });
        } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'CRL AKI value is malformed', err.message, { rfc: 'RFC 5280 §5.2.1' }); }
      }
    }
    const ianExt = extByOid.get('2.5.29.18');
    if (ianExt) {
      if (ianExt.critical) addFinding(report, 'warn', 'RFC5280-5.2.2-CRIT', 'CRL issuerAltName is critical', 'Conforming CRL issuers SHOULD mark issuerAltName non-critical.', { rfc: 'RFC 5280 §5.2.2' });
      else addFinding(report, 'pass', 'RFC5280-5.2.2-CRIT', 'CRL issuerAltName is non-critical', 'Correct per RFC 5280 recommendation.', { rfc: 'RFC 5280 §5.2.2' });
      try { parseGeneralNames(ianExt.inner, 'CRL IssuerAltName'); addFinding(report, 'pass', 'RFC5280-5.2.2-VAL', 'CRL issuerAltName decoded', 'GeneralNames structure valid.', { rfc: 'RFC 5280 §5.2.2' }); } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'CRL issuerAltName is malformed', err.message, { rfc: 'RFC 5280 §5.2.2' }); }
    }
    const crlNumExt = extByOid.get('2.5.29.20');
    if (!crlNumExt) addFinding(report, 'fail', 'RFC5280-5.2.3', 'CRL lacks cRLNumber extension', 'Conforming CRL issuers MUST include the CRL Number extension in all CRLs and mark it non-critical. (OpenSSL ca adds it when crlnumber is configured.)', { rfc: 'RFC 5280 §5.2.3' });
    else {
      if (crlNumExt.critical) addFinding(report, 'fail', 'RFC5280-5.2.3-CRIT', 'cRLNumber is critical', 'Conforming CRL issuers MUST mark cRLNumber NON-critical.', { rfc: 'RFC 5280 §5.2.3' });
      else addFinding(report, 'pass', 'RFC5280-5.2.3-CRIT', 'cRLNumber is non-critical', 'Correct per RFC 5280.', { rfc: 'RFC 5280 §5.2.3' });
      try {
        const num = parseIntegerNode(crlNumExt.inner);
        if (num.negative) addFinding(report, 'fail', 'RFC5280-5.2.3-NEG', 'cRLNumber is negative', 'CRLNumber is a non-negative INTEGER.', { rfc: 'RFC 5280 §5.2.3' });
        else if (num.octets.length > 20) addFinding(report, 'fail', 'RFC5280-5.2.3-LEN', 'cRLNumber exceeds 20 octets', `Got ${num.octets.length} octets; issuers MUST NOT use values longer than 20 octets.`, { rfc: 'RFC 5280 §5.2.3' });
        else addFinding(report, 'pass', 'RFC5280-5.2.3-VAL', 'cRLNumber decoded', num.value.toString(), { rfc: 'RFC 5280 §5.2.3' });
      } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'cRLNumber value is malformed', err.message, { rfc: 'RFC 5280 §5.2.3' }); }
    }
    const deltaExt = extByOid.get('2.5.29.27');
    if (deltaExt) {
      if (!deltaExt.critical) addFinding(report, 'fail', 'RFC5280-5.2.4-CRIT', 'deltaCRLIndicator is not critical', 'The delta CRL indicator is a critical CRL extension.', { rfc: 'RFC 5280 §5.2.4' });
      else addFinding(report, 'pass', 'RFC5280-5.2.4-CRIT', 'deltaCRLIndicator is critical', 'Correct per RFC 5280.', { rfc: 'RFC 5280 §5.2.4' });
      try {
        const base = parseIntegerNode(deltaExt.inner);
        if (base.negative) addFinding(report, 'fail', 'RFC5280-5.2.4-VAL', 'deltaCRLIndicator base number is negative', 'BaseCRLNumber must be non-negative.', { rfc: 'RFC 5280 §5.2.4' });
        else addFinding(report, 'pass', 'RFC5280-5.2.4-VAL', 'deltaCRLIndicator decoded', `base CRL number ${base.value}`, { rfc: 'RFC 5280 §5.2.4' });
      } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'deltaCRLIndicator is malformed', err.message, { rfc: 'RFC 5280 §5.2.4' }); }
    }
    const idpExt = extByOid.get('2.5.29.28');
    if (idpExt) {
      if (!idpExt.critical) addFinding(report, 'fail', 'RFC5280-5.2.5-CRIT', 'issuingDistributionPoint is not critical', 'The issuing distribution point is a critical CRL extension.', { rfc: 'RFC 5280 §5.2.5' });
      else addFinding(report, 'pass', 'RFC5280-5.2.5-CRIT', 'issuingDistributionPoint is critical', 'Correct per RFC 5280.', { rfc: 'RFC 5280 §5.2.5' });
      try { const idp = parseIssuingDistributionPoint(idpExt.inner); addFinding(report, 'pass', 'RFC5280-5.2.5-VAL', 'issuingDistributionPoint decoded', idp.summary, { rfc: 'RFC 5280 §5.2.5' }); for (const w of idp.warnings) addFinding(report, 'fail', w.code, w.title, w.detail, { rfc: 'RFC 5280 §5.2.5' }); }
      catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'issuingDistributionPoint is malformed', err.message, { rfc: 'RFC 5280 §5.2.5' }); }
    }
    const freshExt = extByOid.get('2.5.29.46');
    if (freshExt) {
      if (freshExt.critical) addFinding(report, 'fail', 'RFC5280-5.2.6-CRIT', 'freshestCRL in CRL is critical', 'Conforming CRL issuers MUST mark this extension NON-critical.', { rfc: 'RFC 5280 §5.2.6' });
      else addFinding(report, 'pass', 'RFC5280-5.2.6-CRIT', 'freshestCRL is non-critical', 'Correct per RFC 5280.', { rfc: 'RFC 5280 §5.2.6' });
      if (deltaExt) addFinding(report, 'fail', 'RFC5280-5.2.6-DELTA', 'freshestCRL appears in a delta CRL', 'This extension MUST NOT appear in delta CRLs.', { rfc: 'RFC 5280 §5.2.6' });
      try { parseCrlDistributionPoints(freshExt.inner, 'freshestCRL'); addFinding(report, 'pass', 'RFC5280-5.2.6-VAL', 'freshestCRL decoded', 'CRLDistributionPoints structure valid.', { rfc: 'RFC 5280 §5.2.6' }); } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'freshestCRL is malformed', err.message, { rfc: 'RFC 5280 §5.2.6' }); }
    }

    // Entry extensions
    const seenSerials = new Map();
    for (const entry of crl.revokedEntries) {
      const serialKey = entry.serial.value.toString();
      if (entry.serial.negative) addFinding(report, 'fail', 'RFC5280-5.1.2.6-SERIAL', 'CRL entry serial is negative', `Serial ${serialKey}.`, { rfc: 'RFC 5280 §5.1.2.6' });
      if (seenSerials.has(serialKey)) addFinding(report, 'warn', 'CRL-DUP-SERIAL', 'Duplicate serial number in CRL', `Serial ${serialKey} appears more than once.`, { rfc: 'RFC 5280 §5.1.2.6' });
      seenSerials.set(serialKey, true);
      for (const ext of entry.extensions) {
        if (ext.oid === '2.5.29.21') {
          if (ext.critical) addFinding(report, 'warn', 'RFC5280-5.3.1-CRIT', 'reasonCode entry extension is critical', 'The reasonCode is a non-critical CRL entry extension.', { rfc: 'RFC 5280 §5.3.1' });
          try {
            expectNode(ext.inner, 0, 10, false, 'CRLReason ENUMERATED');
            const v = decodeIntegerContent(ext.inner.content).value;
            if (![0n, 1n, 2n, 3n, 4n, 5n, 6n, 8n, 9n, 10n].includes(v)) addFinding(report, 'fail', 'RFC5280-5.3.1-VAL', 'Invalid CRL reason code', `Got ${v}; valid values are 0..6, 8, 9, 10 (7 is unused).`, { rfc: 'RFC 5280 §5.3.1' });
            else addFinding(report, 'pass', 'RFC5280-5.3.1-VAL', 'CRL entry reasonCode decoded', `serial ${serialKey}: reason ${v}`, { rfc: 'RFC 5280 §5.3.1' });
          } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'reasonCode is malformed', err.message, { rfc: 'RFC 5280 §5.3.1' }); }
        } else if (ext.oid === '2.5.29.24') {
          if (ext.critical) addFinding(report, 'warn', 'RFC5280-5.3.2-CRIT', 'invalidityDate entry extension is critical', 'The invalidity date is a non-critical CRL entry extension.', { rfc: 'RFC 5280 §5.3.2' });
          try {
            expectNode(ext.inner, 0, 24, false, 'InvalidityDate GeneralizedTime');
            parseTimeNode(ext.inner);
            addFinding(report, 'pass', 'RFC5280-5.3.2-VAL', 'invalidityDate decoded', `serial ${serialKey}: ${ext.inner && bytesToAscii(ext.inner.content)}`, { rfc: 'RFC 5280 §5.3.2' });
          } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'invalidityDate is malformed', err.message, { rfc: 'RFC 5280 §5.3.2' }); }
        } else if (ext.oid === '2.5.29.29') {
          if (!ext.critical) addFinding(report, 'fail', 'RFC5280-5.3.3-CRIT', 'certificateIssuer entry extension is not critical', 'Conforming CRL issuers MUST mark certificateIssuer critical.', { rfc: 'RFC 5280 §5.3.3' });
          try { parseGeneralNames(ext.inner, 'CertificateIssuer'); addFinding(report, 'pass', 'RFC5280-5.3.3-VAL', 'certificateIssuer decoded', `serial ${serialKey}`, { rfc: 'RFC 5280 §5.3.3' }); } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'certificateIssuer is malformed', err.message, { rfc: 'RFC 5280 §5.3.3' }); }
        } else if (ext.oid === '2.5.29.23') {
          try { parseOidNode(ext.inner, 'HoldInstructionCode OID'); addFinding(report, 'pass', 'RFC5280-5.3', 'holdInstructionCode decoded', `serial ${serialKey}`, { rfc: 'RFC 5280 §5.3' }); } catch (err) { addFinding(report, 'fail', 'EXT-MALFORMED', 'holdInstructionCode is malformed', err.message, { rfc: 'RFC 5280 §5.3' }); }
        } else {
          addFinding(report, ext.critical ? 'warn' : 'info', 'CRL-ENTRY-EXT-UNKNOWN', `Unrecognised CRL entry extension ${ext.name}${ext.critical ? ' (critical)' : ''}`, ext.critical ? 'A critical CRL entry extension not understood by the relying party makes the CRL unusable for that certificate.' : 'Non-critical entry extension not checked.', { rfc: 'RFC 5280 §5.3' });
        }
      }
    }

    // Unknown CRL extensions
    const knownCrlExt = new Set(['2.5.29.35','2.5.29.18','2.5.29.20','2.5.29.27','2.5.29.28','2.5.29.46']);
    for (const ext of crl.crlExtensions) {
      if (!knownCrlExt.has(ext.oid)) addFinding(report, ext.critical ? 'warn' : 'info', 'CRL-EXT-UNKNOWN', `Unrecognised CRL extension ${ext.name}${ext.critical ? ' (critical)' : ''}`, ext.critical ? 'A CRL with a critical extension the application cannot process MUST NOT be used to determine certificate status.' : 'Non-critical CRL extension not checked.', { rfc: 'RFC 5280 §5.2' });
    }
    report.coverage = [
      'CRL DER structure, version, signature algorithm consistency, issuer, thisUpdate/nextUpdate, revokedCertificates list',
      'CRL extensions: AKI (required keyid), issuerAltName, CRL Number (required), deltaCRLIndicator, issuingDistributionPoint, freshestCRL',
      'CRL entry extensions: reasonCode, invalidityDate, certificateIssuer, holdInstructionCode',
    ];
    return finalizeReport(report);
  }

  function parseIssuingDistributionPoint(node) {
    const fields = parseSeq(node, 'IssuingDistributionPoint');
    if (fields.length === 0) throw new DerError('IssuingDistributionPoint is an empty SEQUENCE');
    const out = { distributionPoint: null, onlyuser: false, onlyCA: false, onlysomereasons: null, indirectCRL: false, onlyattr: false, warnings: [] };
    for (const f of fields) {
      if (f.cls !== 2) throw new DerError('IDP fields must be context-specific');
      if (f.tag === 0) out.distributionPoint = parseDistributionPointNameContent(f);
      else if (f.tag === 1) out.onlyuser = parseImplicitBoolean(f);
      else if (f.tag === 2) out.onlyCA = parseImplicitBoolean(f);
      else if (f.tag === 3) { out.onlysomereasons = parseReasonFlagsBits(decodeBitStringContent(f.content, true)); }
      else if (f.tag === 4) out.indirectCRL = parseImplicitBoolean(f);
      else if (f.tag === 5) out.onlyattr = parseImplicitBoolean(f);
      else throw new DerError(`unexpected IDP field [${f.tag}]`);
    }
    if (out.onlyuser && out.onlyCA) out.warnings.push({ code: 'RFC5280-5.2.5-ONLYBOTH', title: 'IDP sets both onlyuser and onlyCA', detail: 'A CRL cannot contain both only user certificates and only CA certificates.' });
    const bits = [];
    if (out.distributionPoint) bits.push(out.distributionPoint.kind === 'fullName' ? `fullName=${out.distributionPoint.names.map(describeGeneralName).join(',')}` : `relativeName=${out.distributionPoint.value}`);
    if (out.onlyuser) bits.push('onlyUserCerts');
    if (out.onlyCA) bits.push('onlyCACerts');
    if (out.onlysomereasons) bits.push(`onlySomeReasons=${out.onlysomereasons.join(',')}`);
    if (out.indirectCRL) bits.push('indirectCRL');
    if (out.onlyattr) bits.push('onlyAttributeCerts');
    out.summary = bits.join(', ') || '(empty)';
    return out;
  }

  function parseImplicitBoolean(node) {
    if (node.constructed) throw new DerError('IMPLICIT BOOLEAN must be primitive');
    if (node.content.length !== 1) throw new DerError('BOOLEAN must be one octet');
    if (node.content[0] === 0x00) return false;
    if (node.content[0] === 0xff) return true;
    throw new DerError('DER BOOLEAN true must be 0xFF');
  }

  return {
    MAX_INPUT_BYTES,
    OID_NAMES,
    DerError,
    oidName,
    isOid,
    toHex,
    parseDer,
    parsePemOrDer,
    parseCertificateDer,
    parseCrlDer,
    parseCsrDer,
    checkCertificate,
    checkCrl,
    checkCsr,
    createReport,
    addFinding,
    addOverview,
    finalizeReport,
    validDnsName,
    validIp,
    validMailbox,
    validUri,
  };
});
