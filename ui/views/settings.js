/* Settings: Vault, Destinations, Domains, Delivery (with Outbox), Defaults,
   Extension and tokens, Import, Audit, About. */
(() => {
  'use strict';
  var V = window.Veil, h = V.h, B = V.btn;

  var sections = [
    ['vault', 'Vault'], ['destinations', 'Destinations'], ['domains', 'Domains'], ['delivery', 'Delivery'],
    ['defaults', 'Defaults'], ['tokens', 'Extension and tokens'], ['import', 'Import'], ['audit', 'Audit'], ['about', 'About']
  ];

  function pwInput(auto) { return h('input', { type: 'password', autocomplete: auto || 'current-password', required: true }); }

  function toggle(label, checked, onChange, help) {
    var cb = h('input', { type: 'checkbox', checked: checked, onChange: () => { onChange(cb.checked); } });
    return h('div', { class: 'field' }, h('label', { class: 'row' }, cb, label), help ? h('div', { class: 'help' }, help) : null);
  }

  V.views.settings = {
    destroy: function () { if (this.timer) { clearInterval(this.timer); this.timer = null; } },

    render: function (root, params) {
      var sec = params.section || 'vault';
      if (!sections.some((s) => s[0] === sec)) sec = 'vault';
      root.appendChild(h('div', { class: 'page-head' }, h('div', null, h('h1', null, 'Settings'), h('div', { class: 'subtitle' }, 'Vault, destinations, domains, delivery and the extension.'))));
      var nav = h('nav', { class: 'subnav' }, sections.map((s) => {
        return h('a', { href: '#/settings/' + s[0], class: s[0] === sec ? 'active' : '' }, s[1]);
      }));
      var pane = h('div', null, V.spinner());
      root.appendChild(h('div', { class: 'settings' }, nav, pane));
      var fn = this['sec_' + sec];
      return Promise.resolve(fn.call(this, pane)).catch((e) => {
        V.clear(pane);
        pane.appendChild(h('div', { class: 'error' }, V.errorMessage(e)));
      });
    },

    saveSettings: function (patch, msg) {
      return V.api('PATCH', '/v1/settings', patch).then(() => { V.toast(msg || 'Saved'); }, V.fail);
    },

    /* ---------- Vault ---------- */
    sec_vault: function (pane) {
      var self = this;
      return Promise.all([V.api('GET', '/v1/settings'), V.api('GET', '/v1/vault/status')]).then((res) => {
        var settings = res[0], status = res[1];
        V.clear(pane);
        var idle = V.select({ onChange: () => { self.saveSettings({ idle_lock_seconds: idle.value }, 'Idle lock saved'); } },
          [['0', 'Never'], ['900', '15 min'], ['3600', '1 h'], ['43200', '12 h'], ['86400', '24 h']], String(settings.idle_lock_seconds || '0'));
        pane.appendChild(h('div', { class: 'card' },
          h('h2', null, 'Vault'),
          h('p', { class: 'small muted' }, status.locked ? 'Locked.' : 'Unlocked since ' + V.fmtTime(status.unlocked_since) + (status.lock_at ? ', locks at ' + V.fmtTime(status.lock_at) : '') + '.'),
          V.field('Lock after idle', idle, 'The vault locks itself after this much time without use. Incoming mail keeps flowing while locked.'),
          h('div', { class: 'row' },
            B({ onClick: () => { self.changePassword(); } }, 'Change password'),
            B({ onClick: () => { self.rotateRecovery(); } }, 'Rotate recovery key')),
          h('p', { class: 'small muted' }, 'Changing the password keeps every session and token. Recovering with the recovery key (from the unlock screen) sets a new password and revokes every session and API token: the extension must be paired again and CLI or SMTP tokens created anew.')));

        var theme = V.select({ onChange: () => { V.setTheme(theme.value); V.toast('Appearance saved'); } },
          [['system', 'Follow the system'], ['light', 'Light'], ['dark', 'Dark']], V.getTheme());
        pane.appendChild(h('div', { class: 'card' },
          h('h2', null, 'Appearance'),
          V.field('Theme', theme, 'Kept in this browser only. Dark is the default when the system setting is dark.')));

        pane.appendChild(h('div', { class: 'card' },
          h('h2', null, 'Headless unlock'),
          toggle('Unlock automatically at start with a device key', status.device_key, (on) => { self.deviceKey(on); },
            'Stores a key file next to the database so the server can open the vault without your password. Anyone who copies the data directory with that file can read everything. Use it only on a machine you trust fully.')));

        pane.appendChild(h('div', { class: 'card' },
          h('h2', null, 'Export'),
          h('p', { class: 'help' }, 'Downloads every identity with passwords, notes, fields and alias addresses in clear text. Your master password is required again.'),
          B({ onClick: () => { self.exportDialog(); } }, 'Export vault')));
      });
    },

    changePassword: function () {
      var cur = pwInput(), nw = pwInput('new-password'), nw2 = pwInput('new-password');
      V.modal({ title: 'Change master password', body: h('div', null, V.field('Current password', cur), V.field('New password', nw, V.strengthMeter(nw)), V.field('Repeat new password', nw2)),
        onSubmit: function () {
          if (nw.value.length < 8) throw new Error('Use at least 8 characters.');
          if (nw.value !== nw2.value) throw new Error('The two passwords do not match.');
          return V.api('POST', '/v1/vault/password', { current_password: cur.value, new_password: nw.value }).then(() => { V.toast('Password changed'); });
        } });
    },

    rotateRecovery: function () {
      var pw = pwInput();
      V.modal({ title: 'Rotate recovery key', body: h('div', null, h('p', { class: 'help' }, 'The current recovery key stops working and a new one is shown once.'), V.field('Master password', pw)),
        submit: 'Rotate', onSubmit: () => {
          return V.api('POST', '/v1/vault/recovery-key/rotate', { password: pw.value }).then((res) => {
            var root = V.clear(document.getElementById('app'));
            root.appendChild(h('div', { class: 'narrow' }, h('h1', null, 'New recovery key'),
              V.recoveryScreen(res.recovery_key, V.state.session && V.state.session.instance_id, () => { V.go('#/settings/vault'); })));
          });
        } });
    },

    deviceKey: function (enable) {
      var pw = pwInput();
      V.modal({ title: enable ? 'Enable headless unlock' : 'Disable headless unlock', body: h('div', null,
        enable ? h('div', { class: 'notice' }, 'With a device key the vault is only as safe as the server itself. Disk theft or a root compromise exposes every identity.') : null,
        V.field('Master password', pw)), submit: enable ? 'Enable' : 'Disable', onSubmit: () => {
          return V.api('POST', '/v1/vault/device-key', { password: pw.value, enable: enable }).then(() => { V.toast(enable ? 'Device key written' : 'Device key removed'); });
        } }).then(V.done());
    },

    exportDialog: function () {
      var pw = pwInput();
      var fmt = V.select(null, [['json', 'JSON (complete)'], ['csv', 'CSV (identities only)']], 'json');
      var msgs = h('input', { type: 'checkbox' });
      V.modal({ title: 'Export vault', body: h('div', null, V.field('Master password', pw), V.field('Format', fmt), h('label', { class: 'row small' }, msgs, 'Include messages (JSON only)')),
        submit: 'Download', onSubmit: () => {
          return V.api('POST', '/v1/export', { password: pw.value, format: fmt.value, include_messages: msgs.checked && fmt.value === 'json' }, { raw: true }).then((res) => {
            var cd = res.headers.get('Content-Disposition') || '';
            var m = /filename="?([^";]+)"?/.exec(cd);
            return res.blob().then((b) => { V.download(m ? m[1] : 'veil-export.' + fmt.value, b); V.toast('Export downloaded'); });
          });
        } });
    },

    /* ---------- Destinations ---------- */
    sec_destinations: function (pane) {
      var self = this;
      return V.api('GET', '/v1/destinations').then((list) => {
        V.clear(pane);
        pane.appendChild(h('div', { class: 'row between' }, h('h2', null, 'Destinations'),
          B({ class: 'primary', onClick: () => { self.addDestination(); } }, 'Add destination')));
        pane.appendChild(h('p', { class: 'help' }, 'Forwarded mail goes to a verified destination. Replies from a destination are relayed through the alias.'));
        if (!list.length) { pane.appendChild(h('div', { class: 'card' }, V.emptyState('No destinations yet.'))); return; }
        var tbody = h('tbody');
        list.forEach((d) => {
          var state = d.verified_at ? h('span', { class: 'pill ok' }, 'verified') : h('span', { class: 'pill warn' }, 'unverified');
          var health = d.unhealthy_at ? h('span', { class: 'pill danger', title: 'Forwarding paused after ' + d.hard_bounces + ' hard bounces' }, 'unhealthy') : (d.hard_bounces ? h('span', { class: 'pill warn' }, d.hard_bounces + ' bounces') : h('span', { class: 'pill ok' }, 'healthy'));
          var ops = h('td', { class: 'actions' });
          if (!d.verified_at) {
            var code = h('input', { type: 'text', inputmode: 'numeric', placeholder: '6-digit code', class: 'mono', maxlength: '6' });
            ops.appendChild(h('span', { class: 'row' }, code,
              B({ class: 'small', onClick: () => {
                V.api('POST', '/v1/destinations/' + d.id + '/verify', { code: code.value.trim() }).then(V.done('Destination verified'), V.fail);
              } }, 'Verify'),
              B({ class: 'small', onClick: () => {
                V.api('POST', '/v1/destinations/' + d.id + '/resend').then(() => { V.toast('Code sent again'); }, V.fail);
              } }, 'Resend')));
          }
          if (d.verified_at && !d.is_default) ops.appendChild(B({ class: 'small', onClick: () => {
            V.api('PATCH', '/v1/destinations/' + d.id, { is_default: true }).then(V.done(), V.fail);
          } }, 'Set default'));
          if (d.unhealthy_at) ops.appendChild(B({ class: 'small', onClick: () => {
            V.api('PATCH', '/v1/destinations/' + d.id, { healthy: true }).then(V.done('Forwarding resumed'), V.fail);
          } }, 'Mark healthy'));
          V.append(ops, ' ');
          ops.appendChild(B({ class: 'small danger', onClick: () => {
            V.confirm('Delete destination ' + d.address + '?', 'Delete destination', 'Delete').then((ok) => {
              if (!ok) return;
              V.api('DELETE', '/v1/destinations/' + d.id).then(V.done(), (e) => { V.toast(e.code === 'in_use' ? 'Aliases still forward to this destination.' : V.errorMessage(e), 'error'); });
            });
          } }, 'Delete'));
          tbody.appendChild(h('tr', null,
            h('td', { class: 'break' }, d.address, d.is_default ? [' ', h('span', { class: 'pill' }, 'default')] : null, h('div', { class: 'small muted' }, d.kind)),
            h('td', null, state, d.cf_verified_at ? [' ', h('span', { class: 'pill grey', title: 'Verified at Cloudflare' }, 'CF')] : null),
            h('td', null, health),
            ops));
        });
        pane.appendChild(V.table(['Address', 'State', 'Health', ''], tbody));
      });
    },

    addDestination: function () {
      var kind = V.select(null, [['email', 'Email'], ['phone', 'Phone (not available in this release)']], 'email');
      var address = h('input', { type: 'email', placeholder: 'you@example.com', required: true });
      V.modal({ title: 'Add destination', body: h('div', null, V.field('Kind', kind), V.field('Address', address, 'A 6-digit code is sent there when mail delivery is configured. Cloudflare domains also send their own verification mail.')),
        submit: 'Add', onSubmit: () => {
          if (kind.value !== 'email') throw new Error('Phone destinations arrive in a later release.');
          return V.api('POST', '/v1/destinations', { kind: kind.value, address: address.value.trim() }).then(V.done('Destination added'));
        } });
    },

    /* ---------- Domains ---------- */
    sec_domains: function (pane) {
      var self = this;
      return V.api('GET', '/v1/domains').then((list) => {
        V.clear(pane);
        pane.appendChild(h('div', { class: 'row between' }, h('h2', null, 'Domains'),
          B({ class: 'primary', onClick: () => { self.addDomain(); } }, 'Add domain')));
        if (!list.length) { pane.appendChild(h('div', { class: 'card' }, V.emptyState('No domains yet. Add one to start creating aliases.'))); return; }
        list.forEach((d) => { pane.appendChild(self.domainCard(d)); });
      });
    },

    domainCard: function (d) {
      var self = this;
      var card = h('div', { class: 'card' });
      var catchAll = V.select({ onChange: () => {
        V.api('PATCH', '/v1/domains/' + d.id, { catch_all: catchAll.value }).then(() => { V.toast('Catch-all saved'); }, V.fail);
      } }, [['reject', 'Reject unknown addresses'], ['auto_create', 'Auto-create an identity for unknown addresses']], d.catch_all);
      card.appendChild(h('div', { class: 'row between' },
        h('div', null, h('b', { class: 'mono' }, d.name), ' ', h('span', { class: 'pill grey' }, d.backend.replace(/_/g, ' ')), ' ',
          d.dns_ok ? h('span', { class: 'pill ok' }, 'DNS ok') : h('span', { class: 'pill warn' }, d.dns_checked_at ? 'DNS issues' : 'DNS unchecked'),
          d.backend === 'cloudflare_rules' ? [' ', h('span', { class: 'pill grey' }, d.cf_rules_count + ' of ' + (d.cf_rules_limit || 200) + ' rules')] : null),
        h('div', { class: 'row' },
          B({ class: 'small', onClick: () => { self.domainDetail(card, d); } }, 'Details'),
          B({ class: 'small danger', onClick: () => {
            V.confirm('Delete domain ' + d.name + '? Only possible when it has no aliases.', 'Delete domain', 'Delete').then((ok) => {
              if (!ok) return;
              V.api('DELETE', '/v1/domains/' + d.id).then(V.done(), (e) => { V.toast(e.code === 'aliases_exist' ? 'This domain still has aliases.' : V.errorMessage(e), 'error'); });
            });
          } }, 'Delete'))));
      card.appendChild(h('div', { class: 'small muted' }, 'Reply domain ' + (d.reply_domain || d.name) + (d.dkim_selector ? ', DKIM selector ' + d.dkim_selector : '') + (d.dns_checked_at ? ', checked ' + V.fmtAgo(d.dns_checked_at) : '')));
      if (d.caps && d.caps.catch_all) card.appendChild(V.field('Catch-all', catchAll));
      var slot = h('div');
      card.appendChild(slot);
      card.detailSlot = slot;
      return card;
    },

    domainDetail: function (card, d) {
      var self = this;
      var slot = V.clear(card.detailSlot);
      slot.appendChild(V.spinner());
      var jobs = [V.api('GET', '/v1/domains/' + d.id + '/dns')];
      if (d.backend === 'cloudflare_worker') jobs.push(V.api('GET', '/v1/domains/' + d.id + '/worker').catch(() => null));
      return Promise.all(jobs).then((res) => {
        var checks = res[0] || [], worker = res[1];
        V.clear(slot);
        slot.appendChild(h('h3', null, 'DNS and routing checklist'));
        slot.appendChild(self.checklist(checks));
        slot.appendChild(h('div', { class: 'row' },
          B({ class: 'small', onClick: () => {
            slot.appendChild(V.spinner());
            V.api('POST', '/v1/domains/' + d.id + '/check').then(V.done(), V.fail);
          } }, 'Re-check'),
          d.backend !== 'native_smtp' ? B({ class: 'small', onClick: () => {
            V.api('POST', '/v1/domains/' + d.id + '/reconcile').then((r) => {
              V.modal({ title: 'Reconcile result', body: h('div', null,
                h('p', null, r.managed + ' managed rules, ' + r.repaired + ' repaired, ' + (r.missing ? r.missing.length : 0) + ' missing.'),
                r.unmanaged && r.unmanaged.length ? h('div', null, h('p', null, 'Rules not created by veil:'), h('ul', null, r.unmanaged.map((u) => { return h('li', { class: 'mono small' }, u.matcher + ' (' + (u.actions || []).join(', ') + ')'); }))) : null),
                submit: false, cancel: 'Close' });
            }, V.fail);
          } }, 'Reconcile with Cloudflare') : null));
        if (d.backend === 'native_smtp') {
          slot.appendChild(h('h3', null, 'Records to publish'));
          var recs = checks.filter((c) => c.expected);
          slot.appendChild(h('div', { class: 'stack' }, recs.map((c) => {
            return h('div', { class: 'row' }, h('span', { class: 'pill grey' }, c.check.toUpperCase()), h('span', { class: 'mono grow break' }, c.expected),
              B({ class: 'small', onClick: () => { V.copy(c.expected, c.check.toUpperCase() + ' record'); } }, 'Copy'));
          })));
        }
        if (d.backend === 'cloudflare_worker' && worker) {
          slot.appendChild(h('h3', null, 'Worker'));
          slot.appendChild(h('p', { class: 'help' }, worker.secret_set ? 'A worker secret is set. Generate a new one if you lost it; the old one stops working.' : 'No worker secret yet. Generate one and set it as VEIL_SECRET on the worker.'));
          slot.appendChild(h('div', { class: 'row' },
            B({ class: 'small', onClick: () => { V.copy(worker.script, 'Worker script'); } }, 'Copy worker.js'),
            B({ class: 'small', onClick: () => { V.copy(worker.wrangler_toml, 'wrangler.toml'); } }, 'Copy wrangler.toml'),
            B({ class: 'small', onClick: () => {
              V.confirm('Generate a new worker secret? Update the worker right after, or ingress stops.', 'New worker secret', 'Generate').then((ok) => {
                if (!ok) return;
                V.api('POST', '/v1/domains/' + d.id + '/worker-secret').then((r) => { self.showSecret(r.worker_secret); }, V.fail);
              });
            } }, 'New secret')));
          slot.appendChild(h('details', null, h('summary', null, 'worker.js'), h('pre', { class: 'code' }, worker.script)));
          slot.appendChild(h('details', null, h('summary', null, 'wrangler.toml'), h('pre', { class: 'code' }, worker.wrangler_toml)));
        }
      }, (e) => { V.clear(slot); slot.appendChild(h('div', { class: 'error' }, V.errorMessage(e))); });
    },

    checklist: function (checks) {
      var tbody = h('tbody');
      checks.forEach((c) => {
        tbody.appendChild(h('tr', null,
          h('td', null, h('span', { class: 'pill ' + (c.ok ? 'ok' : 'danger') }, c.ok ? 'ok' : 'fail'), ' ', c.check),
          h('td', { class: 'mono break' }, c.expected || ''),
          h('td', { class: 'mono break' }, c.found || h('span', { class: 'muted' }, 'none')),
          h('td', { class: 'small muted' }, c.help || '')));
      });
      return V.table(['Check', 'Expected', 'Found', 'Help'], tbody);
    },

    showSecret: function (secret) {
      V.modal({ title: 'Worker secret', body: h('div', null, h('p', null, 'Shown once. Set it on the worker: wrangler secret put VEIL_SECRET'), h('div', { class: 'keybox' }, secret),
        B({ onClick: () => { V.copy(secret, 'Secret'); } }, 'Copy')), submit: false, cancel: 'Done' }).then(V.done());
    },

    addDomain: function () {
      var self = this;
      V.api('GET', '/v1/secrets').catch(() => []).then((secrets) => {
        var cfSet = (secrets || []).some((s) => s.key === 'cf_api_token' && s.set);
        var backend = V.select(null, [['cloudflare_rules', 'Cloudflare Email Routing, rules (no inbox, simplest)'], ['cloudflare_worker', 'Cloudflare Email Routing, worker (inbox, policy, replies)'], ['native_smtp', 'Native SMTP (veil receives mail on port 25)']], 'cloudflare_worker');
        var token = h('input', { type: 'password', placeholder: cfSet ? 'Token is saved; paste to replace' : 'Cloudflare API token', autocomplete: 'off' });
        var zoneSel = V.select(null, [['', 'Load zones first']], '');
        var zoneStatus = h('span', { class: 'help' }, '');
        var loadZones = B({ class: 'small', onClick: () => {
          loadZones.disabled = true; zoneStatus.textContent = 'Loading';
          var save = token.value ? V.api('PUT', '/v1/secrets/cf_api_token', { value: token.value }) : Promise.resolve();
          save.then(() => V.api('GET', '/v1/cloudflare/zones')).then((zones) => {
            V.clear(zoneSel);
            zones.forEach((z) => { zoneSel.appendChild(V.option(z.zone_id, z.name + (z.email_routing_enabled ? ' (routing enabled)' : ' (routing off, veil enables it)'))); });
            zoneStatus.textContent = zones.length ? '' : 'No zones visible to this token.';
            zoneSel.onchange = () => { var z = zones.filter((x) => x.zone_id === zoneSel.value)[0]; if (z && !name.value) name.value = z.name; };
            zoneSel.onchange();
          }, (e) => { zoneStatus.textContent = e.code === 'cf_token_missing' ? 'Save a Cloudflare API token first.' : V.errorMessage(e); }).then(() => { loadZones.disabled = false; });
        } }, 'Load zones');
        var name = h('input', { type: 'text', placeholder: 'mail.example.com or example.com' });
        var reply = h('input', { type: 'text', placeholder: 'Defaults to the domain itself' });
        var catchAll = V.select(null, [['reject', 'Reject unknown addresses'], ['auto_create', 'Auto-create identities']], 'reject');
        var cfBlock = h('div', null,
          V.field('Cloudflare API token', token, 'Needs Zone.Email Routing Rules edit and Zone.Zone read on the zone. Stored encrypted with the service key.'),
          h('div', { class: 'field' }, h('label', null, 'Zone'), h('div', { class: 'row' }, zoneSel, loadZones), zoneStatus));
        var nativeHelp = h('p', { class: 'help hidden' }, 'Point the MX record of the domain at this server and open port 25. The DNS checklist after creation shows every record.');
        function sync() {
          var cf = backend.value !== 'native_smtp';
          cfBlock.classList.toggle('hidden', !cf);
          nativeHelp.classList.toggle('hidden', cf);
        }
        backend.addEventListener('change', sync);
        sync();
        var body = h('div', null, V.field('Backend', backend), cfBlock, nativeHelp, V.field('Domain name', name), V.field('Reply domain', reply, 'Reverse aliases use this domain. Only change it when replies should come from a different domain.'), V.field('Catch-all', catchAll));
        V.modal({ title: 'Add domain', body: body, submit: 'Create', onSubmit: () => {
          if (!name.value.trim()) throw new Error('Domain name is required.');
          var req = { name: name.value.trim().toLowerCase(), backend: backend.value, catch_all: catchAll.value };
          if (backend.value !== 'native_smtp') {
            if (!zoneSel.value) throw new Error('Pick a Cloudflare zone.');
            req.cf_zone_id = zoneSel.value;
          }
          if (reply.value.trim()) req.reply_domain = reply.value.trim().toLowerCase();
          return V.api('POST', '/v1/domains', req).then((res) => {
            V.toast('Domain added');
            if (res.worker_secret || res.dkim_record) {
              V.modal({ title: 'Domain created', body: h('div', null,
                res.worker_secret ? h('div', null, h('p', null, 'Worker secret, shown once. Set it with: wrangler secret put VEIL_SECRET'), h('div', { class: 'keybox' }, res.worker_secret), B({ onClick: () => { V.copy(res.worker_secret, 'Secret'); } }, 'Copy secret')) : null,
                res.dkim_record ? h('div', null, h('p', null, 'Publish this DKIM TXT record:'), h('div', { class: 'mono break' }, res.dkim_record.name), h('pre', { class: 'code' }, res.dkim_record.value), B({ onClick: () => { V.copy(res.dkim_record.value, 'DKIM record'); } }, 'Copy value')) : null),
                submit: false, cancel: 'Done' }).then(V.done());
            } else V.render();
          });
        } });
      });
    },

    /* ---------- Delivery and Outbox ---------- */
    sec_delivery: function (pane) {
      var self = this;
      return Promise.all([V.api('GET', '/v1/settings'), V.api('GET', '/v1/secrets').catch(() => []), V.api('GET', '/v1/destinations').catch(() => [])]).then((res) => {
        var s = res[0], secrets = res[1] || [], dests = (res[2] || []).filter((d) => d.verified_at);
        var relaySet = secrets.some((x) => x.key === 'relay_password' && x.set);
        V.clear(pane);
        var mode = V.select(null, [['none', 'None (no outbound mail)'], ['relay', 'Relay (SMTP server of a mail provider)'], ['direct', 'Direct (not available in this release)']], s.egress_mode || 'none');
        var host = h('input', { type: 'text', value: s.relay_host || '', placeholder: 'smtp.example.com' });
        var port = h('input', { type: 'number', value: s.relay_port || '587', min: '1', max: '65535' });
        var tls = V.select(null, [['starttls', 'STARTTLS (587)'], ['implicit', 'Implicit TLS (465)']], s.relay_tls || 'starttls');
        var user = h('input', { type: 'text', value: s.relay_username || '', autocomplete: 'off' });
        var pass = h('input', { type: 'password', placeholder: relaySet ? 'Saved; enter to replace' : 'Relay password', autocomplete: 'off' });
        var signs = h('input', { type: 'checkbox', checked: String(s.relay_signs) === '1' || s.relay_signs === true });
        var relayBlock = h('div', { class: 'grid2' }, V.field('Relay host', host), V.field('Port', port), V.field('TLS', tls), V.field('Username', user), V.field('Password', pass),
          h('div', { class: 'field' }, h('label', { class: 'row' }, signs, 'Relay signs DKIM'), h('div', { class: 'help' }, 'Turn on when the relay signs for your domain; veil then skips its own signature.')));
        function sync() { relayBlock.classList.toggle('hidden', mode.value !== 'relay'); }
        mode.addEventListener('change', sync); sync();
        var test = V.select(null, dests.map((d) => [d.address, d.address]), dests[0] ? dests[0].address : '');
        var testOut = h('span', { class: 'help' });
        pane.appendChild(h('div', { class: 'card' }, h('h2', null, 'Outbound mail'),
          V.field('Egress mode', mode), relayBlock,
          h('div', { class: 'row' }, B({ class: 'primary', onClick: () => {
            if (mode.value === 'direct') { V.toast('Direct delivery arrives in a later release', 'error'); return; }
            var patch = { egress_mode: mode.value, relay_host: host.value.trim(), relay_port: port.value, relay_tls: tls.value, relay_username: user.value.trim(), relay_signs: signs.checked ? '1' : '0' };
            var p = pass.value ? V.api('PUT', '/v1/secrets/relay_password', { value: pass.value }) : Promise.resolve();
            p.then(() => self.saveSettings(patch, 'Delivery settings saved')).then(() => { pass.value = ''; });
          } }, 'Save')),
          h('h3', null, 'Send a test mail'),
          dests.length ? h('div', { class: 'row' }, test, B({ onClick: () => {
            testOut.textContent = 'Sending';
            V.api('POST', '/v1/egress/test', { to: test.value }).then((r) => { testOut.textContent = (r.ok ? 'Delivered to the relay. ' : 'Failed. ') + (r.detail || ''); testOut.className = r.ok ? 'ok-text small' : 'danger-text small'; }, (e) => { testOut.textContent = V.errorMessage(e); testOut.className = 'danger-text small'; });
          } }, 'Send test'), testOut) : h('p', { class: 'help' }, 'Verify a destination first.')));

        var dn = V.select({ onChange: () => { self.saveSettings({ display_name_mode: dn.value }); } }, [['sender_at', 'Sender name with address hint, e.g. "Jane (jane at store.com)"'], ['plain', 'Sender name only']], s.display_name_mode || 'sender_at');
        pane.appendChild(h('div', { class: 'card' }, h('h2', null, 'Forwarded mail'),
          V.field('Display name on forwards', dn),
          toggle('Add a veil banner line to forwarded mail', String(s.banner_enabled) === '1' || s.banner_enabled === true, (on) => { self.saveSettings({ banner_enabled: on ? '1' : '0' }); }),
          toggle('Reverse aliases include the sender address', String(s.reverse_alias_include_sender) === '1' || s.reverse_alias_include_sender === true, (on) => { self.saveSettings({ reverse_alias_include_sender: on ? '1' : '0' }); },
            'Makes reverse aliases readable, e.g. ra+token+jane_at_store.com@domain, at the cost of longer addresses.')));

        pane.appendChild(h('h2', null, 'Outbox'));
        self.outboxWrap = h('div');
        pane.appendChild(self.outboxWrap);
        return self.drawOutbox('');
      });
    },

    drawOutbox: function (status) {
      var self = this;
      var wrap = V.clear(this.outboxWrap);
      var filter = V.select({ onChange: () => { self.drawOutbox(filter.value); } }, [['', 'Queued and failed'], ['queued', 'Queued'], ['sending', 'Sending'], ['failed', 'Failed'], ['bounced', 'Bounced'], ['sent', 'Sent']], status);
      wrap.appendChild(h('div', { class: 'toolbar' }, filter));
      wrap.appendChild(V.spinner());
      return V.api('GET', '/v1/outbox' + V.qs({ status: status })).then((list) => {
        wrap.removeChild(wrap.lastChild);
        if (!status) list = list.filter((o) => o.status !== 'sent');
        if (!list.length) { wrap.appendChild(V.emptyState('Nothing in the outbox.')); return; }
        var tbody = h('tbody');
        list.forEach((o) => {
          tbody.appendChild(h('tr', null,
            h('td', null, o.kind),
            h('td', { class: 'mono break' }, o.alias_address),
            h('td', { class: 'mono break' }, (o.envelope_to || []).join(', ')),
            h('td', null, h('span', { class: 'pill ' + (o.status === 'failed' || o.status === 'bounced' ? 'danger' : 'grey') }, o.status), h('div', { class: 'small muted' }, o.attempts + ' attempts' + (o.next_attempt_at ? ', next ' + V.fmtTime(o.next_attempt_at) : ''))),
            h('td', { class: 'small danger-text break' }, o.last_error || ''),
            h('td', { class: 'actions' },
              B({ class: 'small', onClick: () => { V.api('POST', '/v1/outbox/' + o.id + '/retry').then(() => { V.toast('Retry queued'); self.drawOutbox(status); }, V.fail); } }, 'Retry'), ' ',
              B({ class: 'small danger', onClick: () => { V.api('DELETE', '/v1/outbox/' + o.id).then(() => { self.drawOutbox(status); }, V.fail); } }, 'Remove'))));
        });
        wrap.appendChild(V.table(['Kind', 'Alias', 'Recipient', 'Status', 'Error', ''], tbody));
      }, (e) => { wrap.appendChild(h('div', { class: 'error' }, V.errorMessage(e))); });
    },

    /* ---------- Defaults ---------- */
    sec_defaults: function (pane) {
      var self = this;
      return Promise.all([V.api('GET', '/v1/settings'), V.api('GET', '/v1/domains').catch(() => []), V.api('GET', '/v1/destinations').catch(() => [])]).then((res) => {
        var s = res[0], domains = res[1] || [], dests = (res[2] || []).filter((d) => d.verified_at);
        V.clear(pane);
        var fmt = V.select(null, [['words', 'words'], ['site', 'site'], ['chars', 'chars'], ['uuid', 'uuid']], s.default_alias_format || 'words');
        var dom = V.select(null, [['', 'First domain']].concat(domains.map((d) => [d.id, d.name])), s.default_domain_id || '');
        var dest = V.select(null, [['', 'Default destination']].concat(dests.map((d) => [d.id, d.address])), s.default_destination_id || '');
        var policy = V.select(null, [['unrestricted', 'Unrestricted'], ['approval', 'Approval'], ['locked', 'Locked']], s.default_policy || 'unrestricted');
        var fwd = V.select(null, [['1', 'On'], ['0', 'Off (inbox only)']], String(s.default_forward === undefined ? '1' : s.default_forward));
        var keep = V.select(null, [['1', 'Keep a copy in the veil inbox'], ['0', 'Forward only']], String(s.default_keep_copy === undefined ? '1' : s.default_keep_copy));
        var len = h('input', { type: 'number', min: '8', max: '128', value: s.password_length || '20' });
        var sym = V.select(null, [['1', 'Letters, digits and symbols'], ['0', 'Letters and digits only']], String(s.password_symbols === undefined ? '1' : s.password_symbols));
        pane.appendChild(h('div', { class: 'card' }, h('h2', null, 'Defaults for new identities'),
          h('div', { class: 'grid2' }, V.field('Alias format', fmt), V.field('Domain', dom), V.field('Destination', dest), V.field('Policy', policy), V.field('Forwarding', fwd), V.field('Copy', keep), V.field('Password length', len), V.field('Password classes', sym)),
          h('p', { class: 'help' }, 'Changing defaults never changes existing identities.'),
          B({ class: 'primary', onClick: () => {
            self.saveSettings({ default_alias_format: fmt.value, default_domain_id: dom.value, default_destination_id: dest.value, default_policy: policy.value, default_forward: fwd.value, default_keep_copy: keep.value, password_length: len.value, password_symbols: sym.value }, 'Defaults saved');
          } }, 'Save')));
      });
    },

    /* ---------- Extension and tokens ---------- */
    sec_tokens: function (pane) {
      var self = this;
      return V.api('GET', '/v1/tokens').then((list) => {
        V.clear(pane);
        var pairBox = h('div');
        pane.appendChild(h('div', { class: 'card' }, h('h2', null, 'Browser extension'),
          h('p', { class: 'help' }, 'Install the veil extension, open its options page and enter the pairing code shown here together with this server address.'),
          B({ class: 'primary', onClick: () => { self.pair(pairBox); } }, 'Pair a browser'), pairBox));
        pane.appendChild(h('div', { class: 'row between' }, h('h2', null, 'Tokens'),
          B({ onClick: () => { self.createToken(); } }, 'Create CLI or SMTP token')));
        if (!list.length) { pane.appendChild(h('div', { class: 'card' }, V.emptyState('No tokens. Pair a browser or create a CLI token.'))); return; }
        var tbody = h('tbody');
        list.forEach((t) => {
          tbody.appendChild(h('tr', null,
            h('td', null, t.name || h('span', { class: 'muted' }, '(unnamed)'), h('div', { class: 'small muted mono' }, t.prefix)),
            h('td', null, h('span', { class: 'pill grey' }, t.scope)),
            h('td', { class: 'break small hide-phone' }, t.origin || h('span', { class: 'muted' }, 'none')),
            h('td', { class: 'nowrap hide-phone' }, V.fmtDate(t.created_at)),
            h('td', { class: 'nowrap' }, V.fmtAgo(t.last_used_at)),
            h('td', { class: 'actions' }, B({ class: 'small danger', onClick: () => {
              V.confirm('Revoke token "' + (t.name || t.prefix) + '"? The client using it must pair again.', 'Revoke token', 'Revoke').then((ok) => {
                if (!ok) return;
                V.api('DELETE', '/v1/tokens/' + t.id).then(V.done(), V.fail);
              });
            } }, 'Revoke'))));
        });
        pane.appendChild(V.table(['Name', 'Scope', ['Origin', 'hide-phone'], ['Created', 'hide-phone'], 'Last used', ''], tbody));
      });
    },

    pair: function (box) {
      var self = this;
      V.api('POST', '/v1/pairing', {}).then((r) => {
        V.clear(box);
        var count = h('div', { class: 'help' });
        box.appendChild(h('div', { class: 'code-big' }, r.code));
        box.appendChild(count);
        box.appendChild(h('div', { class: 'small muted' }, 'Server address: ' + ((V.state.session && V.state.session.public_url) || location.origin)));
        if (self.timer) clearInterval(self.timer);
        function tick() {
          var left = Math.max(0, Math.round(r.expires_at - Date.now() / 1000));
          count.textContent = left > 0 ? 'Valid for ' + Math.floor(left / 60) + ':' + (left % 60 < 10 ? '0' : '') + (left % 60) : 'Expired. Pair again for a new code.';
          if (left <= 0) { clearInterval(self.timer); self.timer = null; }
        }
        tick();
        self.timer = setInterval(tick, 1000);
      }, V.fail);
    },

    createToken: function () {
      var name = h('input', { type: 'text', placeholder: 'laptop cli' });
      var scope = V.select(null, [['cli', 'cli (full command line access)'], ['smtp', 'smtp (send mail as an alias from a mail client; needs the submission listener)']], 'cli');
      var exp = V.select(null, [['0', 'Never'], ['2592000', '30 days'], ['7776000', '90 days'], ['31536000', '1 year']], '0');
      V.modal({ title: 'Create token', body: h('div', null, V.field('Name', name), V.field('Scope', scope), V.field('Expires', exp)), submit: 'Create', onSubmit: () => {
        var req = { name: name.value.trim(), scope: scope.value };
        if (exp.value !== '0') req.expires_in_seconds = parseInt(exp.value, 10);
        return V.api('POST', '/v1/tokens', req).then((r) => {
          V.modal({ title: 'Token created', body: h('div', null, h('p', null, 'Shown once. Store it in your password manager or pass it to veil login.'), h('div', { class: 'keybox' }, r.token),
            B({ onClick: () => { V.copy(r.token, 'Token'); } }, 'Copy')), submit: false, cancel: 'Done' }).then(V.done());
        });
      } });
    },

    /* ---------- Import ---------- */
    sec_import: function (pane) {
      var self = this;
      V.clear(pane);
      var input = h('input', { type: 'file', accept: '.csv,text/csv' });
      var zone = h('div', { class: 'dropzone' }, h('p', null, 'Drop a CSV export here, or pick a file.'), input,
        h('p', { class: 'small' }, 'Bitwarden and generic CSV are recognized. 1Password, Chrome and LastPass exports: map the columns by hand.'));
      var out = h('div');
      zone.addEventListener('dragover', (ev) => { ev.preventDefault(); zone.classList.add('over'); });
      zone.addEventListener('dragleave', () => { zone.classList.remove('over'); });
      zone.addEventListener('drop', (ev) => { ev.preventDefault(); zone.classList.remove('over'); if (ev.dataTransfer.files[0]) upload(ev.dataTransfer.files[0]); });
      input.addEventListener('change', () => { if (input.files[0]) upload(input.files[0]); });
      function upload(file) {
        V.clear(out);
        if (/\.json$/i.test(file.name)) { out.appendChild(h('div', { class: 'error' }, 'JSON exports cannot be imported. Export as CSV to move identities between instances.')); return; }
        out.appendChild(V.spinner());
        var fd = new FormData();
        fd.append('file', file, file.name);
        V.api('POST', '/v1/import', fd).then((r) => { self.mappingUI(out, r); }, (e) => { V.clear(out); out.appendChild(h('div', { class: 'error' }, V.errorMessage(e))); });
      }
      pane.appendChild(h('div', { class: 'card' }, h('h2', null, 'Import'), zone, out));
    },

    mappingUI: function (out, r) {
      V.clear(out);
      var targets = ['ignore', 'label', 'sites', 'username', 'email', 'password', 'notes', 'totp', 'favorite'];
      var inverse = {};
      Object.keys(r.suggested_mapping || {}).forEach((t) => { if (r.suggested_mapping[t]) inverse[r.suggested_mapping[t]] = t; });
      var selects = {};
      var tbody = h('tbody');
      (r.columns || []).forEach((col) => {
        var sel = V.select(null, targets.map((t) => [t, t]), inverse[col] || 'ignore');
        selects[col] = sel;
        tbody.appendChild(h('tr', null, h('td', { class: 'mono' }, col), h('td', null, sel)));
      });
      var extra = V.select(null, [['notes', 'Append to notes'], ['ignore', 'Ignore']], 'notes');
      var preview = h('tbody');
      (r.preview || []).forEach((row) => {
        preview.appendChild(h('tr', null, (r.columns || []).map((c) => { return h('td', { class: 'small break' }, Array.isArray(row) ? row[r.columns.indexOf(c)] : row[c]); })));
      });
      var result = h('div');
      out.appendChild(h('p', null, 'Detected format: ', h('b', null, r.detected_format || 'generic')));
      out.appendChild(h('h3', null, 'Column mapping'));
      out.appendChild(V.table(['Column', 'Target field'], tbody));
      out.appendChild(V.field('Unmapped columns', extra));
      out.appendChild(h('h3', null, 'Preview (first 5 rows)'));
      out.appendChild(V.table(r.columns || [], preview));
      out.appendChild(h('div', { class: 'row' }, B({ class: 'primary', onClick: () => {
        var mapping = {};
        Object.keys(selects).forEach((col) => { var t = selects[col].value; if (t !== 'ignore') mapping[t] = col; });
        V.clear(result); result.appendChild(V.spinner());
        V.api('POST', '/v1/import/commit', { upload_id: r.upload_id, mapping: mapping, extra_columns: extra.value }).then((res) => {
          V.clear(result);
          result.appendChild(h('div', { class: 'notice' }, 'Imported ' + res.created + ', skipped ' + res.skipped + (res.errors && res.errors.length ? ', ' + V.plural(res.errors.length, 'error') : '') + '.'));
          if (res.errors && res.errors.length) result.appendChild(h('ul', { class: 'small' }, res.errors.map((e) => h('li', null, typeof e === 'string' ? e : JSON.stringify(e)))));
        }, (e) => { V.clear(result); result.appendChild(h('div', { class: 'error' }, V.errorMessage(e))); });
      } }, 'Import'), result));
    },

    /* ---------- Audit ---------- */
    sec_audit: function (pane) {
      return V.api('GET', '/v1/audit?limit=200').then((list) => {
        V.clear(pane);
        pane.appendChild(h('h2', null, 'Audit log'));
        if (!list.length) { pane.appendChild(V.emptyState('No events yet.')); return; }
        var tbody = h('tbody');
        list.forEach((e) => {
          tbody.appendChild(h('tr', null, h('td', { class: 'nowrap small' }, V.fmtTime(e.at)), h('td', { class: 'small mono' }, e.actor), h('td', null, e.event), h('td', { class: 'small break' }, e.detail)));
        });
        pane.appendChild(V.table(['Time', 'Actor', 'Event', 'Detail'], tbody));
      });
    },

    /* ---------- About ---------- */
    sec_about: function (pane) {
      var self = this;
      var s = V.state.session || {};
      V.clear(pane);
      var docWrap = h('div', null, V.spinner());
      pane.appendChild(h('div', { class: 'card' }, h('h2', null, 'About'),
        h('div', { class: 'headers' }, h('b', null, 'Version'), h('span', null, s.version || 'unknown'), h('b', null, 'Instance'), h('span', { class: 'mono' }, s.instance_id || 'unknown'), h('b', null, 'URL'), h('span', { class: 'break' }, s.public_url || location.origin))));
      pane.appendChild(h('div', { class: 'row between' }, h('h2', null, 'Doctor'), B({ onClick: () => { self.doctor(docWrap); } }, 'Run again')));
      pane.appendChild(docWrap);
      return this.doctor(docWrap);
    },

    doctor: function (wrap) {
      V.clear(wrap); wrap.appendChild(V.spinner());
      return V.api('GET', '/v1/doctor').then((list) => {
        V.clear(wrap);
        var tbody = h('tbody');
        list.forEach((c) => {
          tbody.appendChild(h('tr', null, h('td', null, h('span', { class: 'pill ' + (c.ok ? 'ok' : 'danger') }, c.ok ? 'ok' : 'fail')), h('td', null, c.check), h('td', { class: 'small break' }, c.detail)));
        });
        wrap.appendChild(V.table(['', 'Check', 'Detail'], tbody));
      }, (e) => { V.clear(wrap); wrap.appendChild(h('div', { class: 'error' }, V.errorMessage(e))); });
    }
  };
})();
