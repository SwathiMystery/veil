/* Trash: soft deleted identities with days remaining, Restore, Purge now. */
(() => {
  'use strict';
  var V = window.Veil, h = V.h, B = V.btn;

  V.views.trash = {
    render: function (root) {
      var self = this;
      root.appendChild(h('div', { class: 'page-head' },
        h('div', null, h('h1', null, 'Trash'), h('div', { class: 'subtitle' }, 'Deleted identities are kept for 30 days. Their alias addresses stay reserved and reject mail.')),
        h('a', { href: '#/identities', class: 'btn' }, 'Back to identities')));
      var wrap = h('div', null, V.spinner());
      root.appendChild(wrap);
      root.appendChild(h('p', { class: 'help' }, 'Purge removes everything now; a purged alias address can never be reused.'));
      return V.apiAll('/v1/identities?deleted=1').then((items) => {
        V.clear(wrap);
        if (!items.length) { wrap.appendChild(h('div', { class: 'card' }, V.emptyState('The trash is empty.'))); return; }
        var tbody = h('tbody');
        items.forEach((it) => {
          var daysLeft = Math.max(0, Math.ceil((it.deleted_at + 30 * 86400 - Date.now() / 1000) / 86400));
          tbody.appendChild(h('tr', null,
            h('td', null, h('a', { href: '#/identities/' + it.id, class: 'strong' }, it.label || '(no label)')),
            h('td', { class: 'break mono' }, it.alias ? it.alias.address : h('span', { class: 'muted' }, 'none')),
            h('td', { class: 'nowrap hide-phone dim' }, V.fmtTime(it.deleted_at)),
            h('td', { class: 'nowrap' }, h('span', { class: 'pill ' + (daysLeft <= 3 ? 'danger' : daysLeft <= 7 ? 'warn' : 'grey') }, daysLeft + ' d left')),
            h('td', { class: 'actions' },
              B({ class: 'small', onClick: () => {
                V.api('POST', '/v1/identities/' + it.id + '/restore').then(V.done('Restored'), V.fail);
              } }, 'Restore'),
              ' ',
              B({ class: 'small danger', onClick: () => {
                V.confirm('Purge "' + (it.label || it.id) + '" now? Passwords, notes, messages and the alias are destroyed and the address can never be used again.', 'Purge identity', 'Purge').then((ok) => {
                  if (!ok) return;
                  V.api('DELETE', '/v1/identities/' + it.id + '?purge=1').then(V.done('Purged'), V.fail);
                });
              } }, 'Purge now'))));
        });
        wrap.appendChild(V.table(['Label', 'Alias', ['Deleted', 'hide-phone'], 'Expires', ['', 'actions']], tbody));
      });
    }
  };
})();
