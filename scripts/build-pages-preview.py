#!/usr/bin/env python3
"""Build a live interactive GitHub Pages judge preview for ChainShift in dist-pages/."""
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
OUT = ROOT / "dist-pages"
OUT.mkdir(parents=True, exist_ok=True)

snaps = json.loads((ROOT / "docs" / "pages-api-snapshots.json").read_text(encoding="utf-8"))

bridge_js = f"""// Live GitHub Pages Judge Preview Bridge — backed by exact FastAPI runtime snapshots
(function() {{
  const SNAP = {json.dumps(snaps, ensure_ascii=False)};
  const mem = {{
    'SIM-PO-9201': 'initial',
    'SIM-PO-9202': 'initial',
    ins: 'base'
  }};

  function jres(status, data) {{
    return new Response(JSON.stringify(data), {{
      status,
      headers: {{ 'Content-Type': 'application/json; charset=utf-8' }}
    }});
  }}

  const origFetch = window.fetch.bind(window);
  window.fetch = async function(input, init) {{
    const urlStr = typeof input === 'string' ? input : input.url;
    const method = ((init && init.method) || 'GET').toUpperCase();
    const u = new URL(urlStr, window.location.origin);
    const p = u.pathname;

    if (p === '/api/payments/alipay/sandbox-status') {{
      return jres(200, SNAP.sandbox_status);
    }}

    const insMatch = p.match(/^\\/api\\/cases\\/([^/]+)\\/inspection(\\/.*)?$/);
    if (insMatch) {{
      const sub = insMatch[2] || '';
      if (method === 'GET' && sub === '') {{
        const map = {{ base: SNAP.ins_base, auth: SNAP.ins_auth, exec: SNAP.ins_exec, rec: SNAP.ins_rec, part: SNAP.ins_part_ref, full: SNAP.ins_full_ref }};
        return jres(200, map[mem.ins] || SNAP.ins_base);
      }}
      if (method === 'POST' && sub === '/authorize') {{ mem.ins = 'auth'; return jres(200, SNAP.ins_auth); }}
      if (method === 'POST' && sub === '/execute') {{ mem.ins = 'exec'; return jres(200, SNAP.ins_exec); }}
      if (method === 'POST' && sub === '/reconcile') {{ mem.ins = 'rec'; return jres(200, SNAP.ins_rec); }}
      if (method === 'POST' && sub === '/refund') {{
        const body = init && init.body ? JSON.parse(String(init.body)) : {{}};
        const total = (SNAP.ins_base.quote && SNAP.ins_base.quote.amount_minor) || 50000;
        if (mem.ins === 'part' || (body.amount_minor && body.amount_minor >= total)) {{
          mem.ins = 'full';
          return jres(200, SNAP.ins_full_ref);
        }}
        mem.ins = 'part';
        return jres(200, SNAP.ins_part_ref);
      }}
    }}

    const caseMatch = p.match(/^\\/api\\/cases\\/([^/]+)(\\/.*)?$/);
    if (caseMatch) {{
      const cid = caseMatch[1];
      const sub = caseMatch[2] || '';
      const rev = u.searchParams.get('revision');
      if (method === 'GET' && sub === '') {{
        if (rev === '1' && SNAP[cid + '_rev1']) return jres(200, SNAP[cid + '_rev1']);
        const st = mem[cid] || 'initial';
        if (st === 'initial') return jres(200, SNAP[cid + '_initial']);
        if (st === 'extracted') return jres(200, SNAP[cid + '_extracted'].body);
        if (st === 'issued') return jres(200, SNAP[cid + '_issued'].body);
        if (st === 'released') {{
          const r = SNAP[cid + '_released'];
          return jres(200, (r.body && r.body.case) ? r.body.case : r.body);
        }}
      }}
      if (method === 'POST' && sub === '/demo/extract') {{
        if (cid === 'SIM-PO-9201') return jres(409, {{ code: 'NO_CONFLICT_INBOX', message: '正常案例无冲突收件箱待抽取，可直接放行' }});
        mem[cid] = 'extracted';
        return jres(SNAP[cid + '_extracted'].status, SNAP[cid + '_extracted'].body);
      }}
      if (method === 'POST' && sub === '/demo/issue') {{
        mem[cid] = 'issued';
        return jres(SNAP[cid + '_issued'].status, SNAP[cid + '_issued'].body);
      }}
      if (method === 'POST' && sub === '/demo/release') {{
        mem[cid] = 'released';
        const r = SNAP[cid + '_released'];
        return jres(r.status, r.body);
      }}
    }}

    return origFetch(input, init);
  }};
  window.__CHAINSHIFT_PAGES_BRIDGE__ = true;
}})();
"""

(OUT / "pages-demo-bridge.js").write_text(bridge_js, encoding="utf-8")

html = (ROOT / "index.html").read_text(encoding="utf-8")
banner = (
    '<div style="background:#0f172a;color:#e2e8f0;padding:8px 16px;font-size:12px;'
    'border-bottom:1px solid #1e293b;display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;align-items:center">'
    '<span><strong>ChainShift Live GitHub Pages 评委交互预览</strong> · 基于真实 FastAPI Path-B (9/9 PASS) 与官方 <code>alipay-sdk@4.14.0</code> RSA2 响应快照，支持完整点击体验 ¥1,000,000 过期审批拦截、Agent Pay 履约与退款撤权。</span>'
    '<a href="https://github.com/Eric-Cqc/chainshift-agent-pay" style="color:#38bdf8;font-weight:600;text-decoration:none">查看完整 FastAPI + Path-B + Alipay SDK 源码 →</a>'
    '</div>'
)
html = html.replace("<body>", "<body>\n" + banner + '\n<script src="./pages-demo-bridge.js"></script>', 1)
(OUT / "index.html").write_text(html, encoding="utf-8")
(OUT / ".nojekyll").write_text("", encoding="utf-8")
print("Built ChainShift live GitHub Pages preview in dist-pages/")
