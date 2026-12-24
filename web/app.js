// Tracer's single page. Plain script, no build step. Every piece of text that
// came from the server, a log, or a rule is put on the page with textContent,
// never as markup: captured command lines are attacker-shaped by design.
(function () {
  'use strict';

  var TOKEN_KEY = 'tracer-token';
  var app = document.getElementById('app');
  var main;

  function el(tag, attrs, kids) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (key) {
      var value = attrs[key];
      if (value === null || value === undefined || value === false) return;
      if (key === 'class') node.className = value;
      else if (key === 'text') node.textContent = value;
      else if (key.indexOf('on') === 0) node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value === true ? '' : value);
    });
    (kids || []).forEach(function (kid) {
      if (kid === null || kid === undefined || kid === false) return;
      node.appendChild(typeof kid === 'string' ? document.createTextNode(kid) : kid);
    });
    return node;
  }

  function token() { try { return localStorage.getItem(TOKEN_KEY) || ''; } catch (e) { return ''; } }

  function api(method, path, body) {
    var headers = { 'Accept': 'application/json' };
    var options = { method: method, headers: headers };
    if (token()) headers.Authorization = 'Bearer ' + token();
    if (method !== 'GET') {
      headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(body || {});
    }
    return fetch(path, options).then(function (response) {
      return response.json().catch(function () { return {}; }).then(function (data) {
        if (response.status === 401) {
          var given = window.prompt('This Tracer needs its access token:');
          if (given) {
            try { localStorage.setItem(TOKEN_KEY, given.trim()); } catch (e) { /* this page only */ }
            return api(method, path, body);
          }
        }
        if (!response.ok) {
          var detail = data && data.detail;
          throw new Error(typeof detail === 'string' ? detail : 'Request failed (' + response.status + ')');
        }
        return data;
      });
    });
  }

  function notice(kind, text) { return el('div', { class: 'notice ' + kind, role: kind === 'error' ? 'alert' : 'status', text: text }); }
  function when(iso) { return iso ? new Date(iso).toLocaleString() : ''; }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

  // ── shell ──────────────────────────────────────────────────────
  function shell() {
    clear(app);
    var toggle = el('button', {
      class: 'btn sm theme-toggle', type: 'button', 'aria-label': 'Switch between light and dark',
      text: window.tracerTheme.current() === 'dark' ? 'Light' : 'Dark',
      onclick: function () { toggle.textContent = window.tracerTheme.toggle() === 'dark' ? 'Light' : 'Dark'; }
    });
    app.appendChild(el('header', { class: 'topbar' }, [
      el('div', { class: 'brand' }, [el('img', { src: 'favicon.svg', alt: '' }), 'Tracer']),
      el('nav', { class: 'nav', 'aria-label': 'Sections' }, [
        el('button', { type: 'button', 'aria-current': 'page', text: 'Ledger', onclick: function () { location.hash = '#/'; } })
      ]),
      el('div', { class: 'spacer' }),
      toggle
    ]));
    main = el('main', { id: 'main', tabindex: '-1' });
    app.appendChild(main);
  }

  // ── the ledger ─────────────────────────────────────────────────
  var STATUS = {
    detected: 'Detected', missed: 'Missed', blind: 'No logs',
    untested: 'Not run yet', no_test: 'No test'
  };

  function chain(row) {
    var ran = !!row.last_run;
    var logs = ran && row.status !== 'blind';
    function step(label, state) { return el('span', { class: 'step ' + state, text: label }); }
    return [
      step(row.planned ? 'Planned' : 'Not planned', row.planned ? 'yes' : ''),
      step(ran ? 'Ran' : (row.tests.length ? 'Not run' : 'No test'), ran ? 'yes' : ''),
      step(!ran ? 'Logs ?' : (logs ? 'Logs arrived' : 'No logs'), !ran ? '' : (logs ? 'yes' : 'no')),
      step(!ran ? 'Rule ?' : (row.status === 'detected' ? 'Rule fired' : (logs ? 'No rule fired' : 'Could not fire')),
        !ran ? '' : (row.status === 'detected' ? 'yes' : (logs ? 'no' : 'warn')))
    ];
  }

  function ledgerPage() {
    clear(main);
    main.appendChild(el('p', { class: 'muted', text: 'Loading the ledger…' }));
    api('GET', '/api/ledger').then(function (data) {
      clear(main);
      main.appendChild(el('div', { class: 'page-head' }, [el('div', {}, [
        el('h1', { text: 'Detection proof ledger' }),
        el('p', { text: 'For each technique: was it planned, was a test really run here, did the logs record it, and did a rule fire. A missing log and a wrong rule are different problems, and are shown apart.' })
      ])]));

      var counts = data.counts || {};
      function stat(label, n) { return el('div', { class: 'stat' }, [el('b', { text: String(n || 0) }), el('span', { text: label })]); }
      main.appendChild(el('div', { class: 'summary' }, [
        stat('Detected', counts.detected), stat('Missed', counts.missed), stat('No logs', counts.blind),
        stat('Not run yet', (counts.untested || 0) + (counts.no_test || 0)), stat('Stopped working', data.regressed)
      ]));

      var ran = (counts.detected || 0) + (counts.missed || 0) + (counts.blind || 0);
      main.appendChild(el('div', { class: 'row example-link' }, [
        el('span', { class: 'muted', text: ran ? 'New to this?' : 'Nothing has been run here yet, so every row reads “Not run”.' }),
        el('button', { class: 'btn sm' + (ran ? '' : ' primary'), type: 'button', text: 'See an example of the three outcomes', onclick: function () { location.hash = '#/example'; } })
      ]));

      if (!data.run_enabled) {
        main.appendChild(notice('warn', 'Running tests is switched off, so this ledger is read-only. Start Tracer with TRACER_RUN=1 on a lab machine to run them.'));
      }
      if (data.regressed) {
        main.appendChild(notice('error', data.regressed + ' technique(s) that used to be detected no longer are.'));
      }
      (data.problems || []).slice(0, 5).forEach(function (problem) { main.appendChild(notice('warn', problem)); });

      var body = el('tbody');
      data.techniques.forEach(function (row) {
        var open = function () { location.hash = '#/t/' + row.technique; };
        body.appendChild(el('tr', {}, [
          el('td', { class: 'tid', text: row.technique }),
          el('td', {}, [
            el('button', { class: 'link name', type: 'button', text: row.name || 'Technique in your plan or rules', onclick: open }),
            row.regressed ? el('div', {}, [el('span', { class: 'tag attack', text: 'stopped working' })]) : null
          ]),
          el('td', {}, [el('div', { class: 'row' }, chain(row))]),
          el('td', { class: 'small muted', text: row.last_run ? when(row.last_run.started) : '' })
        ]));
      });
      main.appendChild(el('div', { class: 'panel' }, [
        el('table', { class: 'ledger' }, [
          el('thead', {}, [el('tr', {}, [
            el('th', { scope: 'col', text: 'Technique' }), el('th', { scope: 'col', text: 'Name' }),
            el('th', { scope: 'col', text: 'Proof' }), el('th', { scope: 'col', text: 'Last run' })
          ])]),
          body
        ])
      ]));

      main.appendChild(planPanel());
    }).catch(function (error) { clear(main); main.appendChild(notice('error', error.message)); });
  }

  function planPanel() {
    var status = el('div');
    var input = el('input', { type: 'file', accept: '.json,application/json', id: 'plan-file' });
    input.addEventListener('change', function () {
      var file = input.files && input.files[0];
      if (!file) return;
      var reader = new FileReader();
      reader.onload = function () {
        var layer;
        try { layer = JSON.parse(String(reader.result)); }
        catch (e) { clear(status); status.appendChild(notice('error', 'That file is not JSON.')); return; }
        api('POST', '/api/plan', { layer: layer, source: file.name.slice(0, 80) }).then(function (out) {
          clear(status);
          status.appendChild(notice('ok', out.planned + ' technique(s) marked as planned.'));
          ledgerPage();
        }).catch(function (error) { clear(status); status.appendChild(notice('error', error.message)); });
      };
      reader.readAsText(file);
    });
    return el('div', { class: 'panel', style: null }, [
      el('h2', { text: 'Load a plan' }),
      el('p', { class: 'muted', text: 'Choose an ATT&CK Navigator layer, such as the one Siege Tower exports. Its techniques are marked as planned; this replaces the previous plan.' }),
      el('label', { for: 'plan-file', text: 'Navigator layer (.json)' }), input, status
    ]);
  }

  // ── one technique ──────────────────────────────────────────────
  function techniquePage(technique) {
    clear(main);
    main.appendChild(el('p', { class: 'muted', text: 'Loading…' }));
    api('GET', '/api/ledger').then(function (data) {
      var row = null;
      data.techniques.forEach(function (candidate) { if (candidate.technique === technique) row = candidate; });
      clear(main);
      main.appendChild(el('button', { class: 'btn sm back', type: 'button', text: '← Ledger', onclick: function () { location.hash = '#/'; } }));
      if (!row) { main.appendChild(notice('error', 'That technique is not in the ledger.')); return; }

      main.appendChild(el('div', { class: 'page-head' }, [el('div', {}, [
        el('h1', { text: row.technique + ' · ' + (row.name || 'Technique') }),
        el('p', {}, [el('span', { class: 'row' }, chain(row))])
      ])]));

      var result = el('div');
      var tests = el('div', { class: 'panel' }, [el('h2', { text: 'Tests' })]);
      if (!row.tests.length) tests.appendChild(el('p', { class: 'muted', text: 'No test is available for this technique. Point TRACER_ATOMICS at an Atomic Red Team checkout to list more.' }));
      row.tests.forEach(function (test) { tests.appendChild(testBox(test, result)); });
      main.appendChild(tests);
      main.appendChild(result);
      if (row.last_run) showRun(row.last_run.id, result);
    }).catch(function (error) { clear(main); main.appendChild(notice('error', error.message)); });
  }

  function testBox(test, result) {
    var reason = test.blocked ? 'It ' + test.blocked + '.' : test.refused;
    var status = el('div');
    var button = el('button', { class: 'btn primary', type: 'button', text: 'Run this test', disabled: !!reason });
    button.addEventListener('click', function () {
      if (!window.confirm('Run "' + test.name + '" on this machine now?\n\n' + test.command)) return;
      button.disabled = true;
      clear(status);
      status.appendChild(el('p', { class: 'muted', text: 'Running, then reading the logs. This takes a few seconds…' }));
      api('POST', '/api/tests/' + encodeURIComponent(test.guid) + '/run', { confirm: true }).then(function (run) {
        clear(status);
        renderRun(run, result);
        button.disabled = false;
      }).catch(function (error) {
        clear(status);
        status.appendChild(notice('error', error.message));
        button.disabled = false;
      });
    });
    return el('div', { class: 'testbox' }, [
      el('h3', { text: test.name }),
      el('div', { class: 'row' }, [
        el('span', { class: 'tag', text: test.builtin ? 'built in' : 'imported' }),
        el('span', { class: 'tag', text: test.executor === 'powershell' ? 'PowerShell' : 'Command Prompt' }),
        test.elevation_required ? el('span', { class: 'tag attack', text: 'needs administrator' }) : null
      ]),
      el('p', { class: 'muted', text: test.description }),
      el('pre', { class: 'code', text: test.command + (test.cleanup ? '\n\n# cleanup\n' + test.cleanup : '') }),
      el('div', { class: 'row', style: null }, [button, reason ? el('span', { class: 'small muted', text: reason }) : null]),
      status
    ]);
  }

  function showRun(id, target) {
    api('GET', '/api/runs/' + encodeURIComponent(id)).then(function (run) { renderRun(run, target); })
      .catch(function (error) { clear(target); target.appendChild(notice('error', error.message)); });
  }

  var SOURCE_STATE = { ok: 'readable', absent: 'not installed', denied: 'access denied', error: 'read failed' };
  var RULE_STATE = {
    fired: 'Fired', silent: 'Read the log, did not match', blind: 'Its log held nothing from the test',
    no_log: 'Its log is missing or unreadable here', skipped: 'Not about these logs'
  };

  function copyButton(text) {
    var button = el('button', { type: 'button', class: 'btn sm', text: 'Copy' });
    button.addEventListener('click', function () {
      var done = function (label) { button.textContent = label; setTimeout(function () { button.textContent = 'Copy'; }, 1600); };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () { done('Copied'); }, function () { done('Select and copy'); });
      } else { done('Select and copy'); }
    });
    return button;
  }

  // What to change so a run with no logs gets some. Tracer shows the
  // commands; running them is left to the person reading.
  function gapSteps(next) {
    var box = el('div', { class: 'stack' });
    if (!next) {
      box.appendChild(el('p', { class: 'muted', text: 'There is nothing to write a rule from yet. Turn on one of the logs above, then run the test again.' }));
      return box;
    }
    box.appendChild(el('p', { text: next.summary }));
    if (next.findings.length) {
      var found = el('ul', { class: 'gap-found small muted' });
      next.findings.forEach(function (finding) { found.appendChild(el('li', { text: finding.text })); });
      box.appendChild(found);
    }
    if (next.steps.length) {
      var list = el('ol', { class: 'gap-steps' });
      next.steps.forEach(function (step) {
        var item = el('li', {}, [
          el('div', { class: 'name', text: step.title }),
          el('div', { class: 'small', text: step.detail })
        ]);
        if (step.commands.length) {
          item.appendChild(el('div', { class: 'small muted', text: step.needs_admin ? 'Run in an administrator terminal:' : 'Run:' }));
          step.commands.forEach(function (command) {
            item.appendChild(el('div', { class: 'cmd' }, [el('code', { text: command }), copyButton(command)]));
          });
        }
        item.appendChild(el('div', { class: 'small muted', text: 'Gets you: ' + step['for'].join(', ') }));
        list.appendChild(item);
      });
      box.appendChild(list);
      box.appendChild(el('p', { class: 'small muted', text: 'Tracer does not run these for you. After making a change, run the test again.' }));
    }
    return box;
  }

  function renderRun(run, target) {
    clear(target);
    var example = !!run.example;
    var kind = run.verdict === 'detected' ? 'ok' : (run.verdict === 'missed' ? 'error' : 'warn');
    var panel = el('div', { class: 'panel stack' }, [
      el('h2', {}, example ? [el('span', { class: 'tag example', text: 'Example' }), ' ' + run.technique + ' · ' + run.test_name] : ['Last run: ' + run.test_name]),
      notice(kind, (STATUS[run.verdict] || run.verdict) + '. ' + run.why),
      el('dl', { class: 'kv' }, [
        el('dt', { text: 'Ran' }), el('dd', { text: when(run.started) }),
        el('dt', { text: 'Command' }), el('dd', { text: run.command_line }),
        el('dt', { text: 'Exit code' }), el('dd', { text: run.timed_out ? 'timed out' : String(run.exit_code) }),
        el('dt', { text: 'At the time' }), el('dd', { text: STATUS[run.verdict_at_run] || run.verdict_at_run })
      ])
    ]);

    var sources = el('tbody');
    run.sources.forEach(function (source) {
      var good = source.status === 'ok';
      sources.appendChild(el('tr', {}, [
        el('td', {}, [el('div', { class: 'name', text: source.title }), el('div', { class: 'small muted', text: source.log })]),
        el('td', { class: 'st' }, [el('span', { class: 'step ' + (good ? (source.events.length ? 'yes' : '') : 'no'), text: SOURCE_STATE[source.status] || source.status })]),
        el('td', { class: 'st', text: good ? source.events.length + ' from the test' : '' }),
        el('td', { class: 'small muted', text: good && source.events.length ? '' : source.how_to_enable })
      ]));
    });
    panel.appendChild(el('h3', { text: 'Did the logs arrive?' }));
    panel.appendChild(el('table', { class: 'ledger srcs' }, [
      el('thead', {}, [el('tr', {}, [
        el('th', { scope: 'col', text: 'Log' }), el('th', { scope: 'col', text: 'State' }),
        el('th', { scope: 'col', text: 'Events' }), el('th', { scope: 'col', text: 'To get this log' })
      ])]), sources
    ]));

    var events = [];
    run.sources.forEach(function (source) { source.events.forEach(function (event) { events.push([source, event]); }); });
    if (events.length) {
      panel.appendChild(el('h3', { text: 'What was recorded' }));
      events.slice(0, 12).forEach(function (pair) {
        var lines = Object.keys(pair[1]).filter(function (key) { return key.charAt(0) !== '_' && key !== 'Data' && pair[1][key] !== ''; })
          .map(function (key) { return key + ': ' + pair[1][key]; });
        panel.appendChild(el('details', { class: 'event' }, [
          el('summary', {}, [el('span', { class: 'tag', text: pair[0].title }), el('span', { text: 'Event ' + pair[1].EventID })]),
          el('pre', { text: lines.join('\n') })
        ]));
      });
    }

    panel.appendChild(el('h3', { text: 'Rules for this technique' }));
    if (!run.rules.length) panel.appendChild(el('p', { class: 'muted', text: 'There is no rule for this technique yet.' }));
    var list = el('ul', { class: 'checks' });
    run.rules.forEach(function (rule) {
      list.appendChild(el('li', { class: rule.state === 'fired' ? 'pass' : 'fail' }, [
        el('span', { class: 'mark', text: rule.state === 'fired' ? '✓' : '✗' }),
        el('span', {}, [rule.title + ' ', el('span', { class: 'tag', text: rule.origin === 'yours' ? 'yours' : 'starter' })]),
        el('span', { class: 'why', text: RULE_STATE[rule.state] + (rule.background_matches ? ' · also matched ' + rule.background_matches + ' unrelated event(s)' : '') })
      ]));
    });
    if (run.rules.length) panel.appendChild(list);

    if (run.verdict === 'missed' && !example) panel.appendChild(draftArea(run));
    if (run.verdict === 'missed' && example) {
      panel.appendChild(el('h3', { text: 'Close the gap' }));
      panel.appendChild(el('p', { class: 'muted', text: 'When a log arrived and no rule fired, Tracer drafts a rule from the recorded event, with no AI involved. This is the draft for this capture. On a run of your own you can edit it, check it against the capture and save it.' }));
      if (run.draft) panel.appendChild(el('pre', { class: 'code', text: run.draft }));
    }
    if (run.verdict === 'blind') {
      panel.appendChild(el('h3', { text: 'Close the gap' }));
      panel.appendChild(gapSteps(run.next_steps));
    }
    target.appendChild(panel);
  }

  function draftArea(run) {
    var box = el('div', { class: 'stack' });
    var status = el('div');
    var editor = el('textarea', { class: 'code', spellcheck: 'false', 'aria-label': 'Sigma rule', rows: '18' });
    var check = el('button', { class: 'btn', type: 'button', text: 'Check against this capture' });
    var save = el('button', { class: 'btn primary', type: 'button', text: 'Save rule' });
    var tools = el('div', { class: 'stack hidden' }, [editor, el('div', { class: 'row' }, [check, save]), status]);

    function report(result) {
      clear(status);
      var fired = result.state === 'fired';
      status.appendChild(notice(fired && !result.background_matches ? 'ok' : 'warn',
        (fired ? 'This rule fires on the captured test (' + result.matched + ' event(s)).' : 'This rule does not fire on the captured test: ' + (RULE_STATE[result.state] || result.state).toLowerCase() + '.') +
        (result.background_matches ? ' It also matched ' + result.background_matches + ' unrelated event(s) from the same minute, so it may be noisy.' : '') +
        (result.covers_technique ? '' : ' It is not tagged for ' + run.technique + ', so it will not count for this technique.')));
    }
    check.addEventListener('click', function () {
      api('POST', '/api/runs/' + encodeURIComponent(run.id) + '/check', { rule: editor.value })
        .then(report).catch(function (error) { clear(status); status.appendChild(notice('error', error.message)); });
    });
    save.addEventListener('click', function () {
      api('POST', '/api/rules', { rule: editor.value }).then(function () {
        location.hash = '#/t/' + run.technique;
        techniquePage(run.technique);
      }).catch(function (error) { clear(status); status.appendChild(notice('error', error.message)); });
    });
    var start = el('button', { class: 'btn', type: 'button', text: 'Draft a rule from what was recorded' });
    start.addEventListener('click', function () {
      api('POST', '/api/runs/' + encodeURIComponent(run.id) + '/draft', {}).then(function (out) {
        editor.value = out.rule;
        tools.classList.remove('hidden');
        report(out.check);
      }).catch(function (error) { clear(status); tools.classList.remove('hidden'); editor.classList.add('hidden'); check.classList.add('hidden'); save.classList.add('hidden'); status.appendChild(notice('warn', error.message)); });
    });
    box.appendChild(el('h3', { text: 'Close the gap' }));
    box.appendChild(el('p', { class: 'muted', text: 'A draft is built from the recorded event, with no AI involved, and scored at once against this capture. Tighten it before you rely on it.' }));
    box.appendChild(start);
    box.appendChild(tools);
    return box;
  }

  // ── example ────────────────────────────────────────────────────
  // Three recorded runs, shown apart from the ledger and labelled throughout,
  // so a first-time reader can see the outcomes before running anything.
  function examplePage() {
    clear(main);
    main.appendChild(el('p', { class: 'muted', text: 'Loading the example…' }));
    api('GET', '/api/examples').then(function (data) {
      clear(main);
      main.appendChild(el('button', { class: 'btn sm back', type: 'button', text: '← Ledger', onclick: function () { location.hash = '#/'; } }));
      main.appendChild(el('div', { class: 'page-head' }, [el('div', {}, [
        el('h1', { text: 'The three outcomes, by example' }),
        el('p', { text: 'Every run ends one of three ways. Each needs a different fix, which is why Tracer keeps them apart.' })
      ])]));
      main.appendChild(notice('warn', 'Example data. These runs were written for illustration on a made-up machine. They are not in your ledger, do not count toward it, and cannot be saved to it.'));
      data.runs.forEach(function (run) {
        main.appendChild(el('p', { class: 'example-lead' }, [
          el('span', { class: 'step ' + (run.verdict === 'detected' ? 'yes' : (run.verdict === 'missed' ? 'no' : 'warn')), text: STATUS[run.verdict] || run.verdict }),
          ' ' + run.shows
        ]));
        var target = el('div');
        main.appendChild(target);
        renderRun(run, target);
      });
      main.appendChild(el('p', { class: 'muted', text: 'To get results of your own, start Tracer with TRACER_RUN=1 on a lab machine, open a technique in the ledger and run its test.' }));
    }).catch(function (error) { clear(main); main.appendChild(notice('error', error.message)); });
  }

  // ── routing ────────────────────────────────────────────────────
  function route() {
    var match = /^#\/t\/(T\d{4}(?:\.\d{3})?)$/.exec(location.hash);
    if (match) techniquePage(match[1]); else if (location.hash === '#/example') examplePage(); else ledgerPage();
    if (main) main.focus();
  }

  shell();
  window.addEventListener('hashchange', route);
  route();
}());
