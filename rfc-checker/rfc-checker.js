(function (global) {
  'use strict';

  var MAX_BYTES = 1024 * 1024;

  function core() {
    if (global.RfcCheckerCore) return global.RfcCheckerCore;
    if (typeof require === 'function') return require('./rfc-core.js');
    throw new Error('rfc-core.js is not loaded');
  }

  function configLib() {
    if (global.RfcCheckerConfig) return global.RfcCheckerConfig;
    if (typeof require === 'function') return require('./rfc-config.js');
    throw new Error('rfc-config.js is not loaded');
  }

  function byteLength(input) {
    if (typeof input === 'string') return new TextEncoder().encode(input).length;
    if (input instanceof Uint8Array) return input.byteLength;
    if (input instanceof ArrayBuffer) return input.byteLength;
    return 0;
  }

  function decodeUtf8(bytes) {
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  }

  function looksLikeText(bytes) {
    var sample = bytes.subarray(0, Math.min(bytes.length, 4096));
    var control = 0;
    for (var i = 0; i < sample.length; i++) {
      var b = sample[i];
      if (b === 0) return false;
      if (b < 9 || (b > 13 && b < 32)) control++;
    }
    return control === 0;
  }

  function looksLikeConfig(text) {
    var lines = text.split(/\r?\n/);
    var sawAssignment = false;
    for (var i = 0; i < lines.length; i++) {
      var t = lines[i].trim();
      if (!t || t.charAt(0) === '#' || t.charAt(0) === ';') continue;
      if (/^\[[^\]]+\]\s*(?:[#;].*)?$/.test(t)) return true;
      if (/^[A-Za-z0-9_.$:-]+\s*=/.test(t)) sawAssignment = true;
    }
    return sawAssignment;
  }

  function unknownReport(detail) {
    var c = core();
    var report = c.createReport('input', 'Input not recognised');
    c.addFinding(report, 'fail', 'INPUT-KIND', 'Could not determine what this input is', detail, {
      rfc: '',
      remediation: 'Choose the input type explicitly in the Input type list, or paste a complete OpenSSL config, PEM certificate, PEM CRL, or choose a DER file.',
    });
    report.limitations = ['No checks were run because the input type could not be determined.'];
    report.coverage = [];
    return c.finalizeReport(report);
  }

  function reportFailedParse(report, derCode) {
    return report.findings.some(function (f) {
      return f.code === derCode || f.code === 'INPUT-PARSE';
    });
  }

  function runCheck(input, mode) {
    var c = core();
    var cfg = configLib();
    mode = mode || 'auto';
    if (byteLength(input) > MAX_BYTES) throw new Error('Input exceeds the 1 MiB limit.');

    if (mode === 'config') {
      var configText = typeof input === 'string' ? input : decodeUtf8(input instanceof ArrayBuffer ? new Uint8Array(input) : input);
      return cfg.checkOpenSslConfig(configText);
    }
    if (mode === 'certificate') return c.checkCertificate(input);
    if (mode === 'csr') return c.checkCsr(input);
    if (mode === 'crl') return c.checkCrl(input);

    var text = null;
    if (typeof input === 'string') {
      text = input;
    } else {
      var bytes = input instanceof ArrayBuffer ? new Uint8Array(input) : input;
      if (looksLikeText(bytes)) text = decodeUtf8(bytes);
    }

    if (text !== null) {
      var trimmed = text.trim();
      if (!trimmed) return unknownReport('The input is empty.');
      if (/-----BEGIN (NEW )?CERTIFICATE REQUEST-----/.test(text)) {
        return c.checkCsr(text);
      }
      if (/-----BEGIN (CERTIFICATE|X509 CERTIFICATE|TRUSTED CERTIFICATE)-----/.test(text)) {
        return c.checkCertificate(text);
      }
      if (/-----BEGIN (X509 CRL|CRL)-----/.test(text)) {
        return c.checkCrl(text);
      }
      if (/-----BEGIN /.test(text)) {
        return unknownReport('The PEM block type is not a certificate, CSR, or CRL, or the block is incomplete.');
      }
      if (looksLikeConfig(text)) {
        return cfg.checkOpenSslConfig(text);
      }
      return unknownReport('The text is not PEM and does not look like an OpenSSL configuration file (no [section] header or key = value assignment was found).');
    }

    var raw = input instanceof ArrayBuffer ? new Uint8Array(input) : input;
    if (raw && typeof raw.length === 'number') {
      if (raw.length === 0) return unknownReport('The input is empty.');
      var certReport = c.checkCertificate(raw);
      if (!reportFailedParse(certReport, 'CERT-DER')) return certReport;
      var crlReport = c.checkCrl(raw);
      if (!reportFailedParse(crlReport, 'CRL-DER')) return crlReport;
      var csrReport = c.checkCsr(raw);
      if (!reportFailedParse(csrReport, 'CSR-DER')) return csrReport;
      return [certReport, crlReport, csrReport].sort(function (a, b) { return a.summary.fail - b.summary.fail; })[0];
    }

    return unknownReport('The input type is not supported.');
  }

  // ---------------------------------------------------------------------------
  // DOM rendering
  // ---------------------------------------------------------------------------

  function make(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function severityLabel(severity) {
    return { fail: 'FAIL', warn: 'WARNING', pass: 'PASS', info: 'INFO' }[severity] || String(severity).toUpperCase();
  }

  function buildFinding(finding) {
    var li = make('li', 'rfc-finding rfc-finding-' + finding.severity);
    var title = make('p', 'rfc-finding-title');
    title.appendChild(make('span', 'rfc-sev rfc-sev-' + finding.severity, severityLabel(finding.severity)));
    title.appendChild(make('strong', '', finding.title));
    li.appendChild(title);

    var metaParts = [finding.code];
    if (finding.rfc) metaParts.push(finding.rfc);
    if (finding.location) metaParts.push('Location: ' + finding.location);
    li.appendChild(make('p', 'rfc-finding-meta', metaParts.filter(Boolean).join(' · ')));

    if (finding.detail) li.appendChild(make('p', 'rfc-finding-detail', finding.detail));
    if (finding.remediation) li.appendChild(make('p', 'rfc-remediation', 'Fix: ' + finding.remediation));
    return li;
  }

  function buildGroup(title, severity, items) {
    var sec = make('section', 'rfc-finding-group');
    sec.appendChild(make('h3', '', title + ' (' + items.length + ')'));
    if (!items.length) {
      sec.appendChild(make('p', 'rfc-help', 'None.'));
      return sec;
    }
    var list = make('ul', 'rfc-finding-list');
    items.forEach(function (f) { list.appendChild(buildFinding(f)); });
    sec.appendChild(list);
    return sec;
  }

  function renderReport(report, container, statusEl) {
    container.replaceChildren();
    statusEl.className = 'rfc-status';
    var s = report.summary || { pass: 0, warn: 0, fail: 0, info: 0 };
    var statusText;
    if (s.fail > 0) {
      statusText = 'Complete: ' + s.fail + ' failure' + (s.fail === 1 ? '' : 's') + ' found' +
        (s.warn ? ' and ' + s.warn + ' warning' + (s.warn === 1 ? '' : 's') : '') +
        '. Review the failures below.';
      statusEl.className = 'rfc-status rfc-status-error';
    } else if (s.warn > 0) {
      statusText = 'Complete: no failures, ' + s.warn + ' warning' + (s.warn === 1 ? '' : 's') + ' found. Review the warnings below.';
      statusEl.className = 'rfc-status rfc-status-warn';
    } else {
      statusText = 'Complete: no failures or warnings in the checks performed (' + s.pass + ' check' + (s.pass === 1 ? '' : 's') + ' passed).';
      statusEl.className = 'rfc-status rfc-status-ok';
    }
    statusEl.textContent = statusText;

    var card = make('div', 'rfc-result-card ' + (s.fail ? 'rfc-has-fail' : s.warn ? 'rfc-has-warn' : 'rfc-has-ok'));
    var head = make('div', 'rfc-result-heading');
    head.appendChild(make('h2', '', report.title || 'Report'));
    head.appendChild(make('span', 'rfc-result-kind', 'Input type: ' + (report.kind || 'unknown')));
    card.appendChild(head);

    var counts = make('ul', 'rfc-counts');
    counts.setAttribute('aria-label', 'Finding counts');
    [['fail', 'Failure', s.fail], ['warn', 'Warning', s.warn], ['pass', 'Passed', s.pass], ['info', 'Info', s.info]].forEach(function (row) {
      counts.appendChild(make('li', 'rfc-badge rfc-badge-' + row[0], row[1] + ': ' + row[2]));
    });
    card.appendChild(counts);

    if (report.overview && report.overview.length) {
      card.appendChild(make('h3', '', 'Parsed summary'));
      var dl = make('dl', 'rfc-overview');
      report.overview.forEach(function (item) {
        dl.appendChild(make('dt', '', item.label));
        dl.appendChild(make('dd', '', item.value === '' ? '—' : item.value));
      });
      card.appendChild(dl);
    }
    container.appendChild(card);

    var findings = report.findings || [];
    var groups = [
      ['Failures', 'fail'],
      ['Warnings', 'warn'],
      ['Informational', 'info'],
      ['Passed checks', 'pass'],
    ];
    groups.forEach(function (g) {
      var items = findings.filter(function (f) { return f.severity === g[1]; });
      if (g[1] !== 'fail' && !items.length) return;
      container.appendChild(buildGroup(g[0], g[1], items));
    });

    if (report.limitations && report.limitations.length) {
      var lim = make('section', 'rfc-limits');
      lim.appendChild(make('h3', '', 'What this run did not check'));
      var ul = make('ul');
      report.limitations.forEach(function (line) { ul.appendChild(make('li', '', line)); });
      lim.appendChild(ul);
      container.appendChild(lim);
    }
    if (report.coverage && report.coverage.length) {
      var cov = make('section', 'rfc-coverage');
      cov.appendChild(make('h3', '', 'What this run checked'));
      var cul = make('ul');
      report.coverage.forEach(function (line) { cul.appendChild(make('li', '', line)); });
      cov.appendChild(cul);
      container.appendChild(cov);
    }

    container.hidden = false;
  }

  // ---------------------------------------------------------------------------
  // Page wiring
  // ---------------------------------------------------------------------------

  function init() {
    var form = document.getElementById('rfc-form');
    if (!form) return;
    var modeEl = document.getElementById('rfc-mode');
    var fileEl = document.getElementById('rfc-file');
    var fileStatus = document.getElementById('rfc-file-status');
    var textEl = document.getElementById('rfc-text');
    var clearEl = document.getElementById('rfc-clear');
    var submitEl = document.getElementById('rfc-submit');
    var statusEl = document.getElementById('rfc-status');
    var resultsEl = document.getElementById('rfc-results');
    var state = { bytes: null, fileName: '', reading: false };

    function showError(message) {
      statusEl.className = 'rfc-status rfc-status-error';
      statusEl.textContent = message;
      resultsEl.hidden = true;
      resultsEl.replaceChildren();
    }

    function setBusy(busy) {
      submitEl.disabled = busy;
      submitEl.textContent = busy ? 'Checking…' : 'Check input';
    }

    textEl.addEventListener('input', function () {
      if (state.bytes) {
        state.bytes = null;
        state.fileName = '';
        fileEl.value = '';
        fileStatus.textContent = 'No file selected.';
      }
    });

    fileEl.addEventListener('change', function () {
      var file = fileEl.files && fileEl.files[0];
      if (!file) {
        state.bytes = null;
        state.fileName = '';
        fileStatus.textContent = 'No file selected.';
        return;
      }
      if (file.size > MAX_BYTES) {
        state.bytes = null;
        state.fileName = '';
        fileEl.value = '';
        fileStatus.textContent = 'No file loaded.';
        showError('That file is larger than the 1 MiB limit. Choose a smaller file, or paste the relevant text.');
        return;
      }
      state.reading = true;
      fileStatus.textContent = 'Reading ' + file.name + ' locally…';
      file.arrayBuffer().then(function (buffer) {
        var bytes = new Uint8Array(buffer);
        if (bytes.length > MAX_BYTES) throw new Error('Input exceeds the 1 MiB limit.');
        state.bytes = bytes;
        state.fileName = file.name;
        if (looksLikeText(bytes)) {
          textEl.value = decodeUtf8(bytes);
          fileStatus.textContent = 'Loaded ' + file.name + ' (' + bytes.length + ' bytes) locally.';
        } else {
          textEl.value = '';
          fileStatus.textContent = 'Loaded binary file ' + file.name + ' (' + bytes.length + ' bytes) into memory. Its contents are not displayed.';
        }
        statusEl.className = 'rfc-status';
        statusEl.textContent = '';
        resultsEl.hidden = true;
        resultsEl.replaceChildren();
      }).catch(function (err) {
        state.bytes = null;
        state.fileName = '';
        fileEl.value = '';
        fileStatus.textContent = 'No file loaded.';
        showError('Could not read that file locally: ' + (err && err.message ? err.message : 'unknown error') + '.');
      }).then(function () {
        state.reading = false;
      });
    });

    form.addEventListener('submit', function (event) {
      event.preventDefault();
      if (state.reading) {
        showError('Please wait for the file to finish loading.');
        return;
      }
      var pasted = textEl.value;
      var input;
      if (pasted.trim() !== '') {
        input = pasted;
      } else if (state.bytes) {
        input = state.bytes;
      } else {
        showError('Paste an OpenSSL config, PEM certificate, or PEM CRL, or choose a local file first.');
        return;
      }
      if (byteLength(input) > MAX_BYTES) {
        showError('The input is larger than the 1 MiB limit. Only check one config, certificate, or CRL at a time.');
        return;
      }
      setBusy(true);
      statusEl.className = 'rfc-status';
      statusEl.textContent = 'Checking locally in your browser…';
      // Yield once so the busy status can paint before CPU-bound parsing starts.
      global.setTimeout(function () {
        try {
          var report = runCheck(input, modeEl.value);
          renderReport(report, resultsEl, statusEl);
        } catch (err) {
          showError('The checker could not process this input: ' + (err && err.message ? err.message : 'unknown error') + '. Check that the input is complete and try again.');
        } finally {
          setBusy(false);
        }
      }, 0);
    });

    clearEl.addEventListener('click', function () {
      state.bytes = null;
      state.fileName = '';
      fileEl.value = '';
      fileStatus.textContent = 'No file selected.';
      textEl.value = '';
      statusEl.className = 'rfc-status';
      statusEl.textContent = '';
      resultsEl.hidden = true;
      resultsEl.replaceChildren();
      textEl.focus();
    });
  }

  var api = {
    runCheck: runCheck,
    renderReport: renderReport,
    looksLikeConfig: looksLikeConfig,
    looksLikeText: looksLikeText,
  };

  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.RfcCheckerUI = api;

  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
  }
})(typeof window !== 'undefined' ? window : globalThis);
