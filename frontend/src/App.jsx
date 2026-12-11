import React, { useState, useEffect, useRef } from 'react';

const STATUS_META = {
  verified: { label: 'Верифицировано', bg: '#dcfce7', color: '#166534', border: '#22c55e', cardTint: '#f0fdf4' },
  fake: { label: 'Фейк', bg: '#fee2e2', color: '#991b1b', border: '#ef4444', cardTint: '#fef2f2' },
  disputed: { label: 'Спорно', bg: '#ffedd5', color: '#9a3412', border: '#f97316', cardTint: '#fff7ed' },
  pending: { label: 'На проверке', bg: '#fef3c7', color: '#92400e', border: '#f59e0b', cardTint: '#fffbeb' },
};

const INC_STATUS_META = {
  open: { label: 'Открыт', bg: '#fee2e2', color: '#991b1b' },
  investigating: { label: 'Расследуется', bg: '#fef3c7', color: '#92400e' },
  resolved: { label: 'Решён', bg: '#dcfce7', color: '#166534' },
};

const SEV_META = {
  critical: { label: 'Критический', bg: '#7f1d1d', color: '#ffffff' },
  high: { label: 'Высокий', bg: '#fee2e2', color: '#991b1b' },
  medium: { label: 'Средний', bg: '#fef3c7', color: '#92400e' },
  low: { label: 'Низкий', bg: '#e0f2fe', color: '#075985' },
};

const ROLE_META = {
  admin: { label: 'Администратор', bg: '#ccfbf1', color: '#115e59' },
  verifier: { label: 'Верификатор', bg: '#dbeafe', color: '#1e40af' },
  editor: { label: 'Редактор', bg: '#e0e7ff', color: '#3730a3' },
};

const USER_STATUS_META = {
  active: { label: 'Активен', bg: '#dcfce7', color: '#166534' },
  pending_approval: { label: 'Ожидает одобрения', bg: '#fef3c7', color: '#92400e' },
  pending_email: { label: 'Не подтверждён Email', bg: '#e0f2fe', color: '#075985' },
  blocked: { label: 'Заблокирован', bg: '#fee2e2', color: '#991b1b' },
};

const TOAST_STYLES = {
  success: { bg: '#f0fdf4', border: '#16a34a', titleColor: '#166534', icon: '✓' },
  error: { bg: '#fef2f2', border: '#dc2626', titleColor: '#991b1b', icon: '✕' },
  warning: { bg: '#fffbeb', border: '#d97706', titleColor: '#92400e', icon: '⚠' },
  info: { bg: '#f0fdfa', border: '#0d9488', titleColor: '#115e59', icon: 'ℹ' },
};

const HIGHLIGHT_STYLES = {
  added: { bg: '#f0fdf4', border: '#16a34a', badgeBg: '#dcfce7', badgeColor: '#166534' },
  verified: { bg: '#f0fdf4', border: '#16a34a', badgeBg: '#dcfce7', badgeColor: '#166534' },
  fake: { bg: '#fef2f2', border: '#dc2626', badgeBg: '#fee2e2', badgeColor: '#991b1b' },
  disputed: { bg: '#fff7ed', border: '#ea580c', badgeBg: '#ffedd5', badgeColor: '#9a3412' },
  updated: { bg: '#f0fdfa', border: '#0d9488', badgeBg: '#ccfbf1', badgeColor: '#115e59' },
  quarantine: { bg: '#fef2f2', border: '#dc2626', badgeBg: '#fee2e2', badgeColor: '#991b1b' },
};

function getAuditBadge(action) {
  if (!action) return { bg: '#f1f5f9', color: '#334155' };
  if (action.includes('FAIL') || action.includes('BLOCKED') || action.includes('DELETE') || action.includes('PANIC')) {
    return { bg: '#fee2e2', color: '#991b1b' };
  }
  if (action.includes('QUARANTINE') || action.includes('ROLE_CHANGE') || action.includes('REVOKE') || action.includes('STATUS_CHANGE')) {
    return { bg: '#ffedd5', color: '#9a3412' };
  }
  if (action.includes('SUCCESS') || action.includes('VERIFY') || action.includes('CREATE') || action.includes('APPROV') || action.includes('ENABLED')) {
    return { bg: '#dcfce7', color: '#166534' };
  }
  return { bg: '#e0f2fe', color: '#075985' };
}

function getPasswordStrengthError(pw) {
  if (!pw) return 'Введите пароль';
  if (pw.length < 8) return 'Пароль слишком слабый: минимум 8 символов';
  const lower = pw.toLowerCase();
  const weakList = ['qwerty', 'password', '123456', 'admin123', 'letmein'];
  if (weakList.some((w) => lower.includes(w))) {
    return 'Пароль слишком слабый: содержит распространённое словарное слово';
  }
  const hasUpper = /[A-ZА-ЯЁ]/.test(pw);
  const hasLower = /[a-zа-яё]/.test(pw);
  const hasDigit = /\d/.test(pw);
  if (!hasUpper || !hasLower || !hasDigit) {
    return 'Пароль слишком слабый: нужны заглавная буква, строчная буква и цифра';
  }
  return '';
}

function Badge({ label, bg, color }) {
  return (
    <span style={{ display: 'inline-block', padding: '3px 10px', borderRadius: 999, fontSize: 12, fontWeight: 600, background: bg, color, whiteSpace: 'nowrap' }}>
      {label}
    </span>
  );
}

function FieldError({ msg }) {
  if (!msg) return null;
  return <div style={{ fontSize: 11.5, color: '#dc2626', marginTop: 4, fontWeight: 500 }}>⚠ {msg}</div>;
}

function inputStyle(hasError, extra = {}) {
  return {
    width: '100%',
    padding: 9,
    boxSizing: 'border-box',
    border: hasError ? '1.5px solid #dc2626' : '1px solid #cbd5e1',
    background: hasError ? '#fef2f2' : '#ffffff',
    borderRadius: 8,
    outline: 'none',
    fontSize: 13.5,
    ...extra,
  };
}

function ToastContainer({ toasts, onDismiss }) {
  if (!toasts.length) return null;
  return (
    <div style={{ position: 'fixed', top: 18, right: 20, zIndex: 9999, display: 'grid', gap: 10, maxWidth: 400, width: 'calc(100vw - 40px)' }}>
      {toasts.map((t) => {
        const st = TOAST_STYLES[t.type] || TOAST_STYLES.info;
        return (
          <div
            key={t.id}
            style={{
              background: st.bg,
              border: `1px solid ${st.border}`,
              borderLeft: `5px solid ${st.border}`,
              borderRadius: 10,
              padding: '11px 14px',
              boxShadow: '0 10px 25px rgba(15,23,42,0.16)',
              display: 'flex',
              alignItems: 'flex-start',
              gap: 10,
            }}
          >
            <div style={{ width: 22, height: 22, borderRadius: '50%', background: st.border, color: '#fff', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 12, fontWeight: 700, flexShrink: 0, marginTop: 1 }}>
              {st.icon}
            </div>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ fontSize: 13.5, fontWeight: 700, color: st.titleColor }}>{t.title}</div>
              {t.detail && <div style={{ fontSize: 12.5, color: '#334155', marginTop: 2, wordBreak: 'break-word' }}>{t.detail}</div>}
            </div>
            <button type="button" onClick={() => onDismiss(t.id)} style={{ border: 'none', background: 'transparent', color: '#64748b', cursor: 'pointer', fontSize: 16, lineHeight: 1 }}>×</button>
          </div>
        );
      })}
    </div>
  );
}

function DonutChart({ segments, total, subtitle = 'всего' }) {
  const radius = 50;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 20, flexWrap: 'wrap' }}>
      <svg width="132" height="132" viewBox="0 0 132 132">
        <circle cx="66" cy="66" r={radius} fill="none" stroke="#e2e8f0" strokeWidth="17" />
        {segments.map((seg) => {
          const pct = total > 0 ? seg.value / total : 0;
          const dash = pct * circumference;
          const el = (
            <circle
              key={seg.label}
              cx="66"
              cy="66"
              r={radius}
              fill="none"
              stroke={seg.color}
              strokeWidth="17"
              strokeDasharray={`${dash} ${circumference - dash}`}
              strokeDashoffset={-offset}
              transform="rotate(-90 66 66)"
            />
          );
          offset += dash;
          return el;
        })}
        <text x="66" y="62" textAnchor="middle" fontSize="21" fontWeight="700" fill="#0f172a">{total}</text>
        <text x="66" y="79" textAnchor="middle" fontSize="11" fill="#64748b">{subtitle}</text>
      </svg>
      <div style={{ display: 'grid', gap: 7, fontSize: 13 }}>
        {segments.map((seg) => (
          <div key={seg.label} style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span style={{ width: 11, height: 11, borderRadius: 3, background: seg.color, display: 'inline-block' }} />
            <span>{seg.label}: <strong>{seg.value}</strong> ({total > 0 ? Math.round((seg.value / total) * 100) : 0}%)</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function ActivityBarChart({ data }) {
  const items = data || [];
  const maxVal = Math.max(1, ...items.map((d) => Math.max(d.publications || 0, d.incidents || 0)));
  return (
    <div>
      <div style={{ display: 'flex', alignItems: 'flex-end', justifyContent: 'space-between', gap: 8, height: 120, paddingTop: 10 }}>
        {items.map((d) => {
          const pubH = Math.max(4, Math.round(((d.publications || 0) / maxVal) * 96));
          const incH = Math.max(4, Math.round(((d.incidents || 0) / maxVal) * 96));
          return (
            <div key={d.date} style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 4 }}>
              <div style={{ display: 'flex', alignItems: 'flex-end', gap: 3, height: 100 }}>
                <div title={`Публикации: ${d.publications}`} style={{ width: 12, height: d.publications ? pubH : 3, background: '#0d9488', borderRadius: '4px 4px 0 0' }} />
                <div title={`Инциденты: ${d.incidents}`} style={{ width: 12, height: d.incidents ? incH : 3, background: '#dc2626', borderRadius: '4px 4px 0 0' }} />
              </div>
              <div style={{ fontSize: 11, color: '#64748b' }}>{d.date}</div>
            </div>
          );
        })}
      </div>
      <div style={{ display: 'flex', gap: 16, fontSize: 12, color: '#475569', marginTop: 10, justifyContent: 'center' }}>
        <span><span style={{ display: 'inline-block', width: 10, height: 10, background: '#0d9488', borderRadius: 2, marginRight: 5 }} />Публикации</span>
        <span><span style={{ display: 'inline-block', width: 10, height: 10, background: '#dc2626', borderRadius: 2, marginRight: 5 }} />Инциденты</span>
      </div>
    </div>
  );
}

function CaptchaWidget({ token, onVerified, hasError }) {
  const [challenge, setChallenge] = useState(null);
  const [loading, setLoading] = useState(false);
  const [errMsg, setErrMsg] = useState('');

  const startChallenge = async () => {
    if (token || loading) return;
    setLoading(true);
    setErrMsg('');
    try {
      const res = await fetch('/api/auth/captcha');
      if (res.ok) setChallenge(await res.json());
    } finally {
      setLoading(false);
    }
  };

  const submitAnswer = async (ans) => {
    if (!challenge) return;
    setLoading(true);
    setErrMsg('');
    try {
      const res = await fetch('/api/auth/captcha/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ captcha_id: challenge.captcha_id, answer: ans }),
      });
      const data = await res.json();
      if (res.ok && data.verified) {
        setChallenge(null);
        onVerified(data.captcha_token);
      } else {
        setErrMsg(data.error || 'Неверно, попробуйте снова');
        setChallenge(null);
        setTimeout(() => startChallenge(), 350);
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{
      background: hasError && !token ? '#fef2f2' : '#f8fafc',
      border: hasError && !token ? '1.5px solid #dc2626' : token ? '1.5px solid #16a34a' : '1px solid #cbd5e1',
      borderRadius: 8, padding: '10px 12px', marginBottom: 4,
    }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
        <div onClick={startChallenge} style={{ display: 'flex', alignItems: 'center', gap: 10, cursor: token ? 'default' : 'pointer', userSelect: 'none' }}>
          <div style={{
            width: 24, height: 24, borderRadius: 4,
            border: token ? '2px solid #16a34a' : hasError ? '2px solid #dc2626' : '2px solid #94a3b8',
            background: token ? '#dcfce7' : '#ffffff',
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            color: '#16a34a', fontWeight: 700, fontSize: 16,
          }}>
            {token ? '✓' : loading ? '…' : ''}
          </div>
          <span style={{ fontSize: 13.5, fontWeight: 500, color: '#0f172a' }}>
            {token ? 'Я не робот (подтверждено)' : 'Я не робот'}
          </span>
        </div>
        <div style={{ textAlign: 'right', lineHeight: 1.15 }}>
          <div style={{ fontSize: 10, fontWeight: 700, color: '#0d9488' }}>Anti-Bot</div>
          <div style={{ fontSize: 9, color: '#64748b' }}>CAPTCHA</div>
        </div>
      </div>
      {challenge && !token && (
        <div style={{ marginTop: 10, paddingTop: 9, borderTop: '1px solid #e2e8f0', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
          <span style={{ fontSize: 12.5, color: '#334155' }}>Решите: <strong>{challenge.question} = ?</strong></span>
          <div style={{ display: 'flex', gap: 6 }}>
            {(challenge.options || []).map((opt) => (
              <button
                key={opt}
                type="button"
                onClick={() => submitAnswer(opt)}
                style={{ padding: '4px 10px', border: '1px solid #0d9488', background: '#fff', color: '#0f172a', borderRadius: 5, cursor: 'pointer', fontWeight: 600, fontSize: 12.5 }}
              >
                {opt}
              </button>
            ))}
          </div>
        </div>
      )}
      {errMsg && <div style={{ fontSize: 11.5, color: '#dc2626', marginTop: 6 }}>⚠ {errMsg}</div>}
    </div>
  );
}

export default function App() {
  const [token, setToken] = useState(localStorage.getItem('mg_token') || '');
  const [user, setUser] = useState(JSON.parse(localStorage.getItem('mg_user') || 'null'));

  // Guest views: 'landing' | 'login' | 'register' | 'verify_email'
  const [guestView, setGuestView] = useState('landing');
  const [publicStats, setPublicStats] = useState(null);
  const [publicFeed, setPublicFeed] = useState([]);

  // Auth form states (NO QR code!)
  const [loginIdent, setLoginIdent] = useState('admin@mediasecurity.ru');
  const [password, setPassword] = useState('');
  const [username, setUsername] = useState('');
  const [regEmail, setRegEmail] = useState('');
  const [captchaToken, setCaptchaToken] = useState('');

  // Email 2FA & Email Verification state
  const [needEmail2FA, setNeedEmail2FA] = useState(false);
  const [email2FACode, setEmail2FACode] = useState('');
  const [email2FAEmail, setEmail2FAEmail] = useState('');
  const [email2FAMasked, setEmail2FAMasked] = useState('');

  const [verifyEmailAddr, setVerifyEmailAddr] = useState('');
  const [verifyEmailCode, setVerifyEmailCode] = useState('');

  const [error, setError] = useState('');
  const [authFieldErrors, setAuthFieldErrors] = useState({});
  const [infoMsg, setInfoMsg] = useState('');

  // Authenticated app states
  const [tab, setTab] = useState('dashboard');
  const [stats, setStats] = useState(null);
  const [pubs, setPubs] = useState([]);
  const [sources, setSources] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [rules, setRules] = useState([]);
  const [audit, setAudit] = useState([]);
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditError, setAuditError] = useState('');
  const [auditSearch, setAuditSearch] = useState('');
  const [users, setUsers] = useState([]);
  const [requests, setRequests] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [profile, setProfile] = useState(null);

  // Filters & forms
  const [pubSearch, setPubSearch] = useState('');
  const [pubStatusFilter, setPubStatusFilter] = useState('all');
  const [newPub, setNewPub] = useState({ title: '', content: '', source_url: '', source_id: '' });
  const [pubErrors, setPubErrors] = useState({});
  const [editingPubId, setEditingPubId] = useState(null);
  const [versionsMap, setVersionsMap] = useState({});
  const [rssSyncing, setRssSyncing] = useState(false);

  const [newSource, setNewSource] = useState({ name: '', domain: '', trust_score: 75, category: 'Новостной портал', rss_url: '' });
  const [sourceErrors, setSourceErrors] = useState({});

  const [newRule, setNewRule] = useState({ keyword: '', weight: 15, description: '' });
  const [analyzeForm, setAnalyzeForm] = useState({ title: '', content: '', source_url: '' });
  const [analyzeResult, setAnalyzeResult] = useState(null);

  const [newIncident, setNewIncident] = useState({ title: '', severity: 'high', publication_id: '' });
  const [commentDraft, setCommentDraft] = useState({});
  const [approveRoleMap, setApproveRoleMap] = useState({});

  const [pwForm, setPwForm] = useState({ current_password: '', new_password: '' });
  const [newKeyName, setNewKeyName] = useState('');
  const [createdApiKey, setCreatedApiKey] = useState('');

  // Feedback & highlights
  const [toasts, setToasts] = useState([]);
  const [actionBanner, setActionBanner] = useState(null);
  const [highlights, setHighlights] = useState({});
  const [confirmDeleteId, setConfirmDeleteId] = useState(null);
  const bannerTimerRef = useRef(null);

  const pushToast = (type, title, detail = '') => {
    const id = Date.now() + Math.random();
    setToasts((prev) => [{ id, type, title, detail }, ...prev].slice(0, 4));
    setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), 6500);
  };
  const dismissToast = (id) => setToasts((prev) => prev.filter((t) => t.id !== id));

  const showBanner = (type, title, detail = '') => {
    if (bannerTimerRef.current) clearTimeout(bannerTimerRef.current);
    setActionBanner({ type, title, detail });
    bannerTimerRef.current = setTimeout(() => setActionBanner(null), 8500);
  };

  const highlightItem = (id, type, label) => {
    if (!id) return;
    setHighlights((prev) => ({ ...prev, [id]: { type, label } }));
    setTimeout(() => {
      setHighlights((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
    }, 9000);
  };

  const api = async (path, opts = {}) => {
    const res = await fetch('/api' + path, {
      ...opts,
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: 'Bearer ' + token } : {}),
        ...(opts.headers || {}),
      },
    });
    if (res.status === 401 && token) {
      logout(false);
      return null;
    }
    return res;
  };

  const loadPublic = async () => {
    try {
      const [sRes, fRes] = await Promise.all([fetch('/api/stats/public'), fetch('/api/public/feed')]);
      if (sRes.ok) setPublicStats(await sRes.json());
      if (fRes.ok) setPublicFeed(await fRes.json());
    } catch (_) {}
  };

  const loadStats = async () => {
    const sRes = await api('/stats');
    if (sRes?.ok) setStats(await sRes.json());
  };

  const loadAudit = async () => {
    if (user?.role !== 'admin') return;
    setAuditLoading(true);
    setAuditError('');
    try {
      const aRes = await api('/admin/audit');
      if (!aRes) return;
      const data = await aRes.json();
      if (!aRes.ok) {
        setAuditError(data.error || 'Не удалось загрузить журнал аудита');
      } else {
        setAudit(Array.isArray(data) ? data : []);
      }
    } catch (_) {
      setAuditError('Ошибка соединения при загрузке журнала аудита');
    } finally {
      setAuditLoading(false);
    }
  };

  const loadTabData = async (activeTab) => {
    if (!token) return;
    const isAdmin = user?.role === 'admin';
    if (activeTab === 'dashboard') {
      const tasks = [loadStats()];
      if (isAdmin) {
        tasks.push(
          api('/admin/alerts').then(async (r) => { if (r?.ok) setAlerts(await r.json()); }),
          api('/admin/requests').then(async (r) => { if (r?.ok) setRequests(await r.json()); }),
        );
      }
      await Promise.all(tasks);
    } else if (activeTab === 'publications') {
      const [pRes, srcRes] = await Promise.all([api('/publications'), api('/sources')]);
      if (pRes?.ok) setPubs(await pRes.json());
      if (srcRes?.ok) setSources(await srcRes.json());
    } else if (activeTab === 'sources') {
      const srcRes = await api('/sources');
      if (srcRes?.ok) setSources(await srcRes.json());
    } else if (activeTab === 'incidents') {
      const tasks = [api('/incidents').then(async (r) => { if (r?.ok) setIncidents(await r.json()); })];
      if (pubs.length === 0) {
        tasks.push(api('/publications').then(async (r) => { if (r?.ok) setPubs(await r.json()); }));
      }
      await Promise.all(tasks);
    } else if (activeTab === 'rules') {
      const rRes = await api('/rules');
      if (rRes?.ok) setRules(await rRes.json());
    } else if (activeTab === 'requests' && isAdmin) {
      const reqRes = await api('/admin/requests');
      if (reqRes?.ok) setRequests(await reqRes.json());
    } else if (activeTab === 'users' && isAdmin) {
      const uRes = await api('/admin/users');
      if (uRes?.ok) setUsers(await uRes.json());
    } else if (activeTab === 'audit' && isAdmin) {
      await loadAudit();
    } else if (activeTab === 'profile') {
      const profRes = await api('/profile');
      if (profRes?.ok) setProfile(await profRes.json());
    }
  };

  // Lightweight refresh after mutations: only refreshes current tab + sidebar badge stats
  const loadData = async () => {
    if (!token) return;
    await Promise.all([loadTabData(tab), tab === 'dashboard' ? Promise.resolve() : loadStats()]);
  };

  useEffect(() => {
    if (!token) {
      loadPublic();
    } else {
      loadTabData(tab);
      if (tab !== 'dashboard' && !stats) loadStats();
    }
  }, [token, tab]);

  const logout = async (callServer = true) => {
    if (callServer) {
      try { await fetch('/api/auth/logout', { method: 'POST' }); } catch (_) {}
    }
    localStorage.removeItem('mg_token');
    localStorage.removeItem('mg_user');
    setToken('');
    setUser(null);
    setNeedEmail2FA(false);
    setEmail2FACode('');
    setGuestView('landing');
  };

  // --- LOGIN WITH EMAIL 2FA ---
  const handleLogin = async (e) => {
    e.preventDefault();
    setError('');
    setInfoMsg('');
    const errs = {};
    if (!loginIdent.trim()) errs.email = 'Введите email или логин';
    if (!password) errs.password = 'Введите пароль';
    if (needEmail2FA && email2FACode.trim().length !== 6) {
      errs.email_code = 'Введите 6-значный код с почты';
    }
    if (Object.keys(errs).length > 0) {
      setAuthFieldErrors(errs);
      setError(Object.values(errs)[0]);
      return;
    }
    setAuthFieldErrors({});

    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        login: loginIdent.trim(),
        password,
        email_code: needEmail2FA ? email2FACode.trim() : '',
      }),
    });
    const data = await res.json();

    if (res.status === 202 && data.requires_email_verify) {
      setVerifyEmailAddr(data.email || loginIdent.trim());
      setEmail2FAMasked(data.email_masked || '');
      setInfoMsg(data.message || 'Подтвердите ваш email 6-значным кодом');
      setGuestView('verify_email');
      return;
    }

    if (res.status === 202 && data.requires_2fa) {
      setNeedEmail2FA(true);
      setEmail2FAEmail(data.email || loginIdent.trim());
      setEmail2FAMasked(data.email_masked || '');
      setInfoMsg(data.message || 'Введите 6-значный код, отправленный на ваш email');
      return;
    }

    if (!res.ok) {
      if (data.fields) setAuthFieldErrors(data.fields);
      setError(data.error || 'Ошибка входа');
      return;
    }

    localStorage.setItem('mg_token', data.access_token);
    localStorage.setItem('mg_user', JSON.stringify(data.user));
    setToken(data.access_token);
    setUser(data.user);
    setNeedEmail2FA(false);
    setEmail2FACode('');
    setTab('dashboard');
    pushToast('success', 'Вход выполнен', `Добро пожаловать, ${data.user.username}`);
  };

  const resendCode = async (targetEmail, purpose) => {
    setError('');
    const res = await fetch('/api/auth/resend-code', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: targetEmail, purpose }),
    });
    const data = await res.json();
    if (!res.ok) return setError(data.error || 'Не удалось отправить код');
    setInfoMsg(data.message || 'Новый код отправлен на почту');
  };

  // --- REGISTER + EMAIL VERIFICATION ---
  const handleRegister = async (e) => {
    e.preventDefault();
    setError('');
    setInfoMsg('');
    const errs = {};
    if (username.trim().length < 3) errs.username = 'Минимум 3 символа';
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(regEmail.trim())) errs.email = 'Введите корректный email';
    const pwErr = getPasswordStrengthError(password);
    if (pwErr) errs.password = pwErr;
    if (!captchaToken) errs.captcha = 'Пройдите проверку CAPTCHA';
    if (Object.keys(errs).length > 0) {
      setAuthFieldErrors(errs);
      setError(Object.values(errs)[0]);
      return;
    }
    setAuthFieldErrors({});

    const res = await fetch('/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: username.trim(), email: regEmail.trim(), password, captcha_token: captchaToken }),
    });
    const data = await res.json();
    if (!res.ok) {
      if (data.fields) setAuthFieldErrors(data.fields);
      if (res.status === 400) setCaptchaToken('');
      setError(data.error || 'Ошибка регистрации');
      return;
    }
    setCaptchaToken('');
    setVerifyEmailAddr(data.email);
    setEmail2FAMasked(data.email_masked || '');
    setVerifyEmailCode('');
    setInfoMsg(data.message || 'Введите 6-значный код, отправленный на ваш email');
    setGuestView('verify_email');
  };

  const handleVerifyEmail = async (e) => {
    e.preventDefault();
    setError('');
    if (verifyEmailCode.trim().length !== 6) {
      setError('Введите 6-значный код подтверждения');
      return;
    }
    const res = await fetch('/api/auth/verify-email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: verifyEmailAddr, code: verifyEmailCode.trim() }),
    });
    const data = await res.json();
    if (!res.ok) {
      setError(data.error || 'Неверный или истёкший код');
      return;
    }
    setVerifyEmailCode('');
    setLoginIdent(verifyEmailAddr);
    setPassword('');
    setInfoMsg(data.message || 'Email подтверждён! Ожидайте одобрения администратором.');
    setGuestView('login');
  };

  // --- PUBLICATIONS ACTIONS ---
  const savePub = async (e) => {
    e.preventDefault();
    const errs = {};
    if (newPub.title.trim().length < 5) errs.title = 'Заголовок минимум 5 символов';
    if (newPub.content.trim().length < 15) errs.content = 'Текст минимум 15 символов';
    if (!/^https?:\/\/[^\s/$.?#].[^\s]*$/i.test(newPub.source_url.trim())) errs.source_url = 'URL должен начинаться с http:// или https://';
    if (Object.keys(errs).length > 0) {
      setPubErrors(errs);
      pushToast('error', 'Ошибка валидации', Object.values(errs)[0]);
      return;
    }
    setPubErrors({});
    const isEdit = !!editingPubId;
    const res = await api(isEdit ? `/publications/${editingPubId}` : '/publications', {
      method: isEdit ? 'PUT' : 'POST',
      body: JSON.stringify(newPub),
    });
    if (!res) return;
    const data = await res.json();
    if (!res.ok) {
      if (data.fields) setPubErrors(data.fields);
      pushToast('error', 'Ошибка сохранения', data.error || 'Проверьте данные');
      return;
    }
    setNewPub({ title: '', content: '', source_url: '', source_id: '' });
    setEditingPubId(null);
    await loadData();
    highlightItem(isEdit ? editingPubId : data.id, 'added', isEdit ? 'Обновлено · SHA-256 пересчитан' : '+ Новая публикация');
    pushToast('success', isEdit ? 'Публикация обновлена' : 'Публикация добавлена', `Риск: ${data.risk_score}% · SHA-256: ${data.content_hash.slice(0, 12)}...`);
  };

  const verifyPub = async (pub, status) => {
    const res = await api(`/publications/${pub.id}/verify`, { method: 'PATCH', body: JSON.stringify({ status }) });
    if (!res) return;
    const data = await res.json();
    if (!res.ok) return pushToast('error', 'Ошибка', data.error || 'Нет прав');
    await loadData();
    const sm = STATUS_META[status];
    highlightItem(pub.id, status, `Статус: ${sm.label}`);
    pushToast(status === 'verified' ? 'success' : status === 'fake' ? 'error' : 'warning', `Вердикт: ${sm.label}`, `«${pub.title}»`);
    if (data.auto_quarantined) {
      showBanner('warning', 'Сработал авто-карантин источника', 'Источник переведён в карантин после подтверждения 2 и более фейков');
    }
  };

  const triggerPanicAlert = async (pub) => {
    const res = await api(`/publications/${pub.id}/alert`, { method: 'POST' });
    if (!res) return;
    const data = await res.json();
    if (!res.ok) return pushToast('error', 'Ошибка', data.error || 'Не удалось отправить тревогу');
    await loadData();
    highlightItem(pub.id, 'fake', '🚨 Отправлен сигнал тревоги');
    pushToast('error', 'Сигнал тревоги отправлен!', `Открыт критический инцидент по «${pub.title}»`);
  };

  const deletePub = async (pub) => {
    const res = await api(`/publications/${pub.id}`, { method: 'DELETE' });
    setConfirmDeleteId(null);
    if (!res?.ok) return pushToast('error', 'Ошибка удаления', 'Недостаточно прав');
    await loadData();
    pushToast('error', 'Публикация удалена', `«${pub.title}» удалена из реестра`);
  };

  const loadVersions = async (pid) => {
    if (versionsMap[pid]) {
      setVersionsMap((prev) => { const n = { ...prev }; delete n[pid]; return n; });
      return;
    }
    const res = await api(`/publications/${pid}/versions`);
    if (res?.ok) {
      const list = await res.json();
      setVersionsMap((prev) => ({ ...prev, [pid]: list }));
    }
  };

  const syncRSS = async () => {
    setRssSyncing(true);
    try {
      const res = await api('/publications/sync-rss', { method: 'POST' });
      if (res?.ok) {
        const data = await res.json();
        await loadData();
        pushToast('info', 'RSS-синхронизация завершена', `Добавлено ${data.added} публикаций из ${data.feeds_checked} лент`);
      }
    } finally {
      setRssSyncing(false);
    }
  };

  // --- SOURCES ACTIONS ---
  const createSource = async (e) => {
    e.preventDefault();
    const res = await api('/sources', { method: 'POST', body: JSON.stringify({ ...newSource, trust_score: Number(newSource.trust_score) }) });
    if (!res) return;
    const data = await res.json();
    if (!res.ok) {
      if (data.fields) setSourceErrors(data.fields);
      return pushToast('error', 'Ошибка добавления источника', data.error || 'Проверьте поля');
    }
    setNewSource({ name: '', domain: '', trust_score: 75, category: 'Новостной портал', rss_url: '' });
    setSourceErrors({});
    await loadData();
    highlightItem(data.id, data.quarantined ? 'quarantine' : 'added', data.quarantined ? 'В карантине' : '+ Добавлен');
    pushToast('success', 'Источник СМИ добавлен', `«${data.name}» (${data.domain})`);
  };

  const updateSource = async (src, patch) => {
    const res = await api(`/sources/${src.id}`, { method: 'PATCH', body: JSON.stringify(patch) });
    if (!res?.ok) return pushToast('error', 'Ошибка обновления источника');
    await loadData();
    pushToast('info', 'Источник обновлён', `«${src.name}»`);
  };

  const deleteSource = async (src) => {
    const res = await api(`/sources/${src.id}`, { method: 'DELETE' });
    setConfirmDeleteId(null);
    if (!res?.ok) return pushToast('error', 'Ошибка удаления источника');
    await loadData();
    pushToast('error', 'Источник удалён', `«${src.name}»`);
  };

  // --- INCIDENTS ACTIONS ---
  const createIncident = async (e) => {
    e.preventDefault();
    const res = await api('/incidents', { method: 'POST', body: JSON.stringify(newIncident) });
    if (!res) return;
    const data = await res.json();
    if (!res.ok) return pushToast('error', 'Ошибка', data.error || 'Проверьте поля');
    setNewIncident({ title: '', severity: 'high', publication_id: '' });
    await loadData();
    pushToast('warning', 'Инцидент открыт', 'Запись добавлена в реестр расследований');
  };

  const updateIncident = async (inc, status) => {
    const res = await api(`/incidents/${inc.id}`, { method: 'PATCH', body: JSON.stringify({ status, resolution: inc.resolution || '' }) });
    if (!res?.ok) return pushToast('error', 'Ошибка обновления инцидента');
    await loadData();
    pushToast('success', 'Статус инцидента обновлён', `→ ${INC_STATUS_META[status]?.label || status}`);
  };

  const addIncidentComment = async (iid) => {
    const body = (commentDraft[iid] || '').trim();
    if (!body) return;
    const res = await api(`/incidents/${iid}/comments`, { method: 'POST', body: JSON.stringify({ body }) });
    if (res?.ok) {
      setCommentDraft((prev) => ({ ...prev, [iid]: '' }));
      await loadData();
      pushToast('info', 'Комментарий добавлен');
    }
  };

  // --- RULES & ANALYZER ---
  const createRule = async (e) => {
    e.preventDefault();
    const res = await api('/rules', { method: 'POST', body: JSON.stringify({ ...newRule, weight: Number(newRule.weight) }) });
    if (!res) return;
    const data = await res.json();
    if (!res.ok) return pushToast('error', 'Ошибка', data.error || 'Проверьте поля');
    setNewRule({ keyword: '', weight: 15, description: '' });
    await loadData();
    pushToast('success', 'Правило детекции добавлено', `Маркер «${data.keyword}» (+${data.weight})`);
  };

  const runAnalyze = async (e) => {
    e.preventDefault();
    const res = await api('/analyze', { method: 'POST', body: JSON.stringify(analyzeForm) });
    if (res?.ok) setAnalyzeResult(await res.json());
  };

  // --- ADMIN: REQUESTS, USERS, EXPORTS ---
  const approveRequest = async (reqUser) => {
    const role = approveRoleMap[reqUser.id] || 'editor';
    const res = await api(`/admin/requests/${reqUser.id}/approve`, { method: 'POST', body: JSON.stringify({ role }) });
    if (!res?.ok) return pushToast('error', 'Не удалось одобрить заявку');
    await loadData();
    pushToast('success', 'Заявка одобрена', `${reqUser.username} активирован с ролью ${ROLE_META[role]?.label || role}`);
  };

  const deleteUser = async (targetUser, isRequest = false) => {
    const res = await api(`/admin/users/${targetUser.id}`, { method: 'DELETE' });
    setConfirmDeleteId(null);
    if (!res) return;
    const data = await res.json();
    if (!res.ok) return pushToast('error', 'Ошибка', data.error || 'Не удалось удалить');
    await loadData();
    pushToast('error', isRequest ? 'Заявка отклонена' : 'Пользователь удалён', targetUser.username);
  };

  const changeRole = async (targetUser, role) => {
    const res = await api(`/admin/users/${targetUser.id}/role`, { method: 'PATCH', body: JSON.stringify({ role }) });
    if (!res) return;
    const data = await res.json();
    if (!res.ok) return pushToast('error', 'Ошибка смены роли', data.error || 'Отклонено');
    await loadData();
    highlightItem(targetUser.id, 'updated', `Роль: ${ROLE_META[role]?.label}`);
    pushToast('success', 'Роль обновлена', `${targetUser.username} → ${role}`);
  };

  const toggleUserStatus = async (targetUser) => {
    const nextActive = !targetUser.is_active;
    const res = await api(`/admin/users/${targetUser.id}/status`, { method: 'PATCH', body: JSON.stringify({ is_active: nextActive }) });
    if (!res?.ok) return pushToast('error', 'Ошибка изменения статуса');
    await loadData();
    pushToast(nextActive ? 'success' : 'warning', nextActive ? 'Аккаунт разблокирован' : 'Аккаунт заблокирован', targetUser.username);
  };

  const downloadFile = async (endpoint, fallbackName, label) => {
    const res = await fetch('/api' + endpoint, { headers: { Authorization: 'Bearer ' + token } });
    if (!res.ok) return pushToast('error', 'Ошибка выгрузки', `Не удалось скачать ${label}`);
    const sha = res.headers.get('X-Report-SHA256') || '';
    const blob = await res.blob();
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fallbackName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(url);
    pushToast('success', `${label} загружен`, sha ? `SHA-256: ${sha.slice(0, 16)}...` : '');
  };

  // --- PROFILE ACTIONS (Email 2FA toggle, Password, Sessions, API Keys) ---
  const toggleEmail2FA = async (enabled) => {
    const res = await api('/profile/2fa/toggle', { method: 'POST', body: JSON.stringify({ enabled }) });
    if (!res?.ok) return pushToast('error', 'Не удалось обновить настройку 2FA');
    await loadData();
    const updatedUser = { ...user, email_2fa_enabled: enabled };
    setUser(updatedUser);
    localStorage.setItem('mg_user', JSON.stringify(updatedUser));
    pushToast(enabled ? 'success' : 'warning', enabled ? 'Email 2FA включена' : 'Email 2FA отключена', enabled ? 'При каждом входе на вашу почту будет отправляться 6-значный код' : 'Вход выполняется только по паролю');
  };

  const changePassword = async (e) => {
    e.preventDefault();
    const res = await api('/profile/change-password', { method: 'POST', body: JSON.stringify(pwForm) });
    if (!res) return;
    const data = await res.json();
    if (!res.ok) return pushToast('error', 'Ошибка смены пароля', data.error || 'Проверьте поля');
    localStorage.setItem('mg_token', data.access_token);
    setToken(data.access_token);
    setPwForm({ current_password: '', new_password: '' });
    await loadData();
    pushToast('success', 'Пароль обновлён', 'Все остальные сессии завершены');
  };

  const revokeSessions = async () => {
    const res = await api('/profile/revoke-sessions', { method: 'POST' });
    if (res?.ok) {
      const data = await res.json();
      localStorage.setItem('mg_token', data.access_token);
      setToken(data.access_token);
      await loadData();
      pushToast('info', 'Сессии отозваны', 'Токены на других устройствах аннулированы');
    }
  };

  const createApiKey = async (e) => {
    e.preventDefault();
    const res = await api('/profile/api-keys', { method: 'POST', body: JSON.stringify({ name: newKeyName }) });
    if (!res) return;
    const data = await res.json();
    if (!res.ok) return pushToast('error', 'Ошибка создания ключа', data.error || 'Укажите название');
    setCreatedApiKey(data.api_key);
    setNewKeyName('');
    await loadData();
    pushToast('success', 'API-ключ создан', 'Сохраните ключ сейчас — повторно он не отобразится');
  };

  // =========================================================================
  // GUEST VIEWS: LANDING PAGE, LOGIN (WITH EMAIL 2FA), REGISTER, VERIFY EMAIL
  // =========================================================================
  if (!token) {
    if (guestView === 'landing') {
      return (
        <div style={{ minHeight: '100vh', background: '#f8fafc', color: '#0f172a' }}>
          {/* Top Navigation Bar (inspired by RGR_TMP index.html) */}
          <header style={{ background: '#ffffff', borderBottom: '1px solid #e2e8f0', position: 'sticky', top: 0, zIndex: 50 }}>
            <div style={{ maxWidth: 1180, margin: '0 auto', padding: '14px 24px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 16, flexWrap: 'wrap' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <div style={{ width: 34, height: 34, borderRadius: 9, background: 'linear-gradient(135deg, #0f172a, #0d9488)', color: '#fff', display: 'flex', alignItems: 'center', justifyContent: 'center', fontWeight: 800, fontSize: 16 }}>M</div>
                <div>
                  <div style={{ fontSize: 18, fontWeight: 800, color: '#0f172a', lineHeight: 1.1 }}>MediaGuard</div>
                  <div style={{ fontSize: 11, color: '#0d9488', fontWeight: 600 }}>Платформа безопасности СМИ</div>
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                <a href="/docs" target="_blank" rel="noreferrer" style={{ color: '#475569', textDecoration: 'none', fontSize: 13.5, fontWeight: 500 }}>Swagger API</a>
                <button type="button" onClick={() => { setError(''); setInfoMsg(''); setGuestView('register'); }} style={{ padding: '8px 16px', background: '#fff', color: '#0f172a', border: '1px solid #cbd5e1', borderRadius: 8, cursor: 'pointer', fontWeight: 600, fontSize: 13.5 }}>
                  Регистрация
                </button>
                <button type="button" onClick={() => { setError(''); setInfoMsg(''); setNeedEmail2FA(false); setGuestView('login'); }} style={{ padding: '8px 18px', background: '#0d9488', color: '#fff', border: 'none', borderRadius: 8, cursor: 'pointer', fontWeight: 600, fontSize: 13.5 }}>
                  Войти в систему
                </button>
              </div>
            </div>
          </header>

          {/* Hero Section */}
          <section style={{ background: 'linear-gradient(135deg, #0f172a 0%, #134e4a 55%, #0d9488 100%)', color: '#ffffff', padding: '72px 24px 64px', textAlign: 'center' }}>
            <div style={{ maxWidth: 820, margin: '0 auto' }}>
              <div style={{ display: 'inline-block', padding: '5px 14px', borderRadius: 999, background: 'rgba(255,255,255,0.14)', fontSize: 12.5, fontWeight: 600, marginBottom: 16 }}>
                Защита информационного пространства · SHA-256 · Email 2FA · RBAC
              </div>
              <h1 style={{ margin: '0 0 14px', fontSize: 40, fontWeight: 800, lineHeight: 1.18 }}>
                Ситуационный центр безопасности СМИ и медиаресурсов
              </h1>
              <p style={{ margin: '0 auto 28px', maxWidth: 640, fontSize: 17, color: '#ccfbf1', lineHeight: 1.55 }}>
                Централизованный мониторинг источников, автоматический анализ дезинформации, контроль криптографической целостности публикаций и оперативное реагирование на инциденты.
              </p>
              <div style={{ display: 'flex', justifyContent: 'center', gap: 14, flexWrap: 'wrap' }}>
                <button type="button" onClick={() => { setError(''); setInfoMsg(''); setGuestView('login'); }} style={{ padding: '13px 26px', background: '#ffffff', color: '#0f172a', border: 'none', borderRadius: 10, cursor: 'pointer', fontWeight: 700, fontSize: 15, boxShadow: '0 8px 24px rgba(0,0,0,0.2)' }}>
                  Открыть дашборд
                </button>
                <button type="button" onClick={() => { setError(''); setInfoMsg(''); setGuestView('register'); }} style={{ padding: '13px 26px', background: 'transparent', color: '#ffffff', border: '2px solid rgba(255,255,255,0.7)', borderRadius: 10, cursor: 'pointer', fontWeight: 700, fontSize: 15 }}>
                  Подать заявку на доступ
                </button>
              </div>
            </div>
          </section>

          {/* Key Metrics (Public Stats) */}
          <section style={{ maxWidth: 1180, margin: '0 auto', padding: '48px 24px 24px' }}>
            <h2 style={{ textAlign: 'center', fontSize: 26, margin: '0 0 28px', color: '#0f172a' }}>Ключевые показатели платформы</h2>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 18 }}>
              {[
                ['Источников СМИ', publicStats?.total_sources ?? '—', '#0f172a', `В карантине: ${publicStats?.quarantined_sources ?? 0}`],
                ['Проверено публикаций', publicStats?.verified_publications ?? '—', '#16a34a', `Всего в реестре: ${publicStats?.total_publications ?? 0}`],
                ['Выявлено фейков', publicStats?.fake_publications ?? '—', '#dc2626', `Активных инцидентов: ${publicStats?.open_incidents ?? 0}`],
                ['Нарушений SHA-256', publicStats?.integrity_broken ?? 0, (publicStats?.integrity_broken || 0) > 0 ? '#dc2626' : '#0d9488', 'Контроль целостности контента'],
              ].map(([title, val, color, sub]) => (
                <div key={title} style={{ background: '#fff', borderRadius: 14, padding: 22, boxShadow: '0 4px 16px rgba(15,23,42,0.06)', border: '1px solid #e2e8f0' }}>
                  <div style={{ fontSize: 13, color: '#64748b', fontWeight: 600 }}>{title}</div>
                  <div style={{ fontSize: 34, fontWeight: 800, color, margin: '6px 0' }}>{val}</div>
                  <div style={{ fontSize: 12, color: '#94a3b8' }}>{sub}</div>
                </div>
              ))}
            </div>
          </section>

          {/* Team Section (matching RGR_TMP "Наша команда") */}
          <section style={{ background: '#f1f5f9', padding: '44px 24px', marginTop: 28 }}>
            <div style={{ maxWidth: 1180, margin: '0 auto' }}>
              <h2 style={{ textAlign: 'center', fontSize: 26, margin: '0 0 26px', color: '#0f172a' }}>Команда мониторинга и роли доступа</h2>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 18 }}>
                {[
                  ['Администраторов', publicStats?.admins ?? 0, '#0d9488', 'Одобрение заявок, управление RBAC, аудит безопасности и экспорт отчётов в PDF'],
                  ['Верификаторов', publicStats?.verifiers ?? 0, '#2563eb', 'Экспертиза публикаций, расследование инцидентов, карантин и правила детекции'],
                  ['Редакторов', publicStats?.editors ?? 0, '#4f46e5', 'Подача публикаций на проверку, отслеживание вердиктов и сигнал тревоги'],
                ].map(([label, cnt, color, desc]) => (
                  <div key={label} style={{ background: '#fff', borderRadius: 14, padding: 24, textAlign: 'center', boxShadow: '0 2px 10px rgba(15,23,42,0.05)', border: '1px solid #e2e8f0' }}>
                    <div style={{ fontSize: 36, fontWeight: 800, color }}>{cnt}</div>
                    <div style={{ fontSize: 16, fontWeight: 700, marginTop: 4, marginBottom: 8 }}>{label}</div>
                    <div style={{ fontSize: 13, color: '#64748b', lineHeight: 1.45 }}>{desc}</div>
                  </div>
                ))}
              </div>
            </div>
          </section>

          {/* Public Verified Feed */}
          <section style={{ maxWidth: 1180, margin: '0 auto', padding: '44px 24px 64px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12, marginBottom: 20 }}>
              <h2 style={{ margin: 0, fontSize: 24 }}>Витрина верифицированных публикаций</h2>
              <span style={{ fontSize: 12.5, color: '#16a34a', fontWeight: 600 }}>✓ Отображаются только проверенные материалы с целой контрольной суммой SHA-256</span>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: 16 }}>
              {publicFeed.slice(0, 6).map((item) => (
                <div key={item.id} style={{ background: '#fff', borderRadius: 12, padding: 18, border: '1px solid #e2e8f0', borderTop: '4px solid #16a34a', boxShadow: '0 2px 8px rgba(15,23,42,0.04)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 8 }}>
                    <Badge label={item.source_name} bg="#f0fdfa" color="#115e59" />
                    <span style={{ fontSize: 11.5, color: '#16a34a', fontWeight: 600 }}>Доверие {item.trust_score}/100</span>
                  </div>
                  <div style={{ fontSize: 15.5, fontWeight: 700, marginBottom: 8 }}>{item.title}</div>
                  <p style={{ fontSize: 13, color: '#475569', margin: '0 0 10px', lineHeight: 1.45 }}>{item.content}</p>
                  <div style={{ fontSize: 11, color: '#94a3b8' }}>SHA-256: <code>{item.content_hash?.slice(0, 18)}...</code></div>
                </div>
              ))}
            </div>
          </section>
        </div>
      );
    }

    // --- AUTH CARD WRAPPER (LOGIN / REGISTER / EMAIL VERIFY) ---
    return (
      <div style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 20, background: 'linear-gradient(135deg, #0f172a 0%, #0f766e 100%)' }}>
        <div style={{ background: '#fff', padding: 34, borderRadius: 14, width: 420, maxWidth: '100%', boxShadow: '0 18px 45px rgba(0,0,0,0.28)' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
            <span style={{ fontSize: 12.5, fontWeight: 700, color: '#0d9488' }}>MediaGuard · Безопасность СМИ</span>
            <button type="button" onClick={() => { setError(''); setInfoMsg(''); setNeedEmail2FA(false); setGuestView('landing'); }} style={{ border: 'none', background: 'transparent', color: '#64748b', cursor: 'pointer', fontSize: 12.5 }}>
              ← На главную
            </button>
          </div>

          {guestView === 'login' && (
            <form onSubmit={handleLogin} noValidate>
              <h2 style={{ margin: '4px 0 6px' }}>{needEmail2FA ? 'Подтверждение входа (2FA)' : 'Вход в систему'}</h2>
              <p style={{ color: '#64748b', fontSize: 13, margin: '0 0 16px' }}>
                {needEmail2FA ? `Введите 6-значный код, отправленный на ${email2FAMasked || email2FAEmail}` : 'Авторизация с поддержкой двухфакторной защиты по Email'}
              </p>

              {infoMsg && <div style={{ background: '#f0fdf4', border: '1px solid #86efac', borderLeft: '4px solid #16a34a', color: '#166534', padding: '10px 12px', borderRadius: 8, marginBottom: 12, fontSize: 13 }}>✓ {infoMsg}</div>}
              {error && <div style={{ background: '#fef2f2', border: '1px solid #fca5a5', borderLeft: '4px solid #dc2626', color: '#991b1b', padding: '10px 12px', borderRadius: 8, marginBottom: 12, fontSize: 13 }}>⚠ {error}</div>}

              {!needEmail2FA ? (
                <>
                  <div style={{ marginBottom: 10 }}>
                    <input placeholder="Email или логин" value={loginIdent} onChange={(e) => { setLoginIdent(e.target.value); setAuthFieldErrors((p) => ({ ...p, email: '' })); }} style={inputStyle(!!authFieldErrors.email, { padding: 10 })} />
                    <FieldError msg={authFieldErrors.email} />
                  </div>
                  <div style={{ marginBottom: 14 }}>
                    <input type="password" placeholder="Пароль" value={password} onChange={(e) => { setPassword(e.target.value); setAuthFieldErrors((p) => ({ ...p, password: '' })); }} style={inputStyle(!!authFieldErrors.password, { padding: 10 })} />
                    <FieldError msg={authFieldErrors.password} />
                  </div>
                </>
              ) : (
                <div style={{ marginBottom: 14 }}>
                  <div style={{ background: '#f0fdf4', border: '1px solid #86efac', borderRadius: 8, padding: '10px 12px', marginBottom: 12, fontSize: 12.5, color: '#166534' }}>
                    <strong>Двухфакторная аутентификация по Email:</strong> письмо с 6-значным кодом отправлено на вашу почту (проверьте также папку «Спам»).
                  </div>
                  <input
                    placeholder="Введите 6-значный код"
                    maxLength={6}
                    value={email2FACode}
                    onChange={(e) => { setEmail2FACode(e.target.value.replace(/\D/g, '')); setAuthFieldErrors((p) => ({ ...p, email_code: '' })); }}
                    style={inputStyle(!!authFieldErrors.email_code, { padding: 12, textAlign: 'center', fontSize: 20, letterSpacing: 6, fontWeight: 700 })}
                  />
                  <FieldError msg={authFieldErrors.email_code} />
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 8, fontSize: 12.5 }}>
                    <button type="button" onClick={() => resendCode(email2FAEmail, 'login_2fa')} style={{ border: 'none', background: 'transparent', color: '#0d9488', cursor: 'pointer', fontWeight: 600, padding: 0 }}>
                      Отправить код повторно
                    </button>
                    <button type="button" onClick={() => { setNeedEmail2FA(false); setEmail2FACode(''); setError(''); setInfoMsg(''); }} style={{ border: 'none', background: 'transparent', color: '#64748b', cursor: 'pointer', padding: 0 }}>
                      Сменить аккаунт
                    </button>
                  </div>
                </div>
              )}

              <button type="submit" style={{ width: '100%', padding: 12, background: '#0d9488', color: '#fff', border: 'none', borderRadius: 8, cursor: 'pointer', fontWeight: 700, fontSize: 14 }}>
                {needEmail2FA ? 'Подтвердить код и войти' : 'Войти'}
              </button>

              <p style={{ textAlign: 'center', fontSize: 13, marginTop: 14, marginBottom: 0, color: '#475569' }}>
                Нет аккаунта?{' '}
                <a href="#" onClick={(e) => { e.preventDefault(); setError(''); setInfoMsg(''); setAuthFieldErrors({}); setNeedEmail2FA(false); setGuestView('register'); }} style={{ color: '#0d9488', fontWeight: 600, textDecoration: 'none' }}>
                  Зарегистрироваться
                </a>
              </p>
            </form>
          )}

          {guestView === 'register' && (
            <form onSubmit={handleRegister} noValidate>
              <h2 style={{ margin: '4px 0 6px' }}>Регистрация</h2>
              <p style={{ color: '#64748b', fontSize: 13, margin: '0 0 16px' }}>После подтверждения email заявка поступит администратору</p>

              {error && <div style={{ background: '#fef2f2', border: '1px solid #fca5a5', borderLeft: '4px solid #dc2626', color: '#991b1b', padding: '10px 12px', borderRadius: 8, marginBottom: 12, fontSize: 13 }}>⚠ {error}</div>}

              <div style={{ marginBottom: 10 }}>
                <input placeholder="Логин (например: editor_petrov)" value={username} onChange={(e) => { setUsername(e.target.value); setAuthFieldErrors((p) => ({ ...p, username: '' })); }} style={inputStyle(!!authFieldErrors.username, { padding: 10 })} />
                <FieldError msg={authFieldErrors.username} />
              </div>
              <div style={{ marginBottom: 10 }}>
                <input type="email" placeholder="Email (для 2FA-кодов)" value={regEmail} onChange={(e) => { setRegEmail(e.target.value); setAuthFieldErrors((p) => ({ ...p, email: '' })); }} style={inputStyle(!!authFieldErrors.email, { padding: 10 })} />
                <FieldError msg={authFieldErrors.email} />
              </div>
              <div style={{ marginBottom: 12 }}>
                <input
                  type="password"
                  placeholder="Пароль (от 8 символов: A-Z, a-z, 0-9)"
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    if (authFieldErrors.password) {
                      setAuthFieldErrors((p) => ({ ...p, password: getPasswordStrengthError(e.target.value) }));
                    }
                  }}
                  onBlur={() => {
                    if (password.length > 0) {
                      setAuthFieldErrors((p) => ({ ...p, password: getPasswordStrengthError(password) }));
                    }
                  }}
                  style={inputStyle(!!authFieldErrors.password, { padding: 10 })}
                />
                <FieldError msg={authFieldErrors.password} />
              </div>
              <div style={{ marginBottom: 12 }}>
                <CaptchaWidget token={captchaToken} hasError={!!authFieldErrors.captcha} onVerified={(tok) => { setCaptchaToken(tok); setAuthFieldErrors((p) => ({ ...p, captcha: '' })); }} />
                <FieldError msg={authFieldErrors.captcha} />
              </div>

              <button type="submit" style={{ width: '100%', padding: 12, background: '#0d9488', color: '#fff', border: 'none', borderRadius: 8, cursor: 'pointer', fontWeight: 700, fontSize: 14 }}>
                Создать аккаунт и получить код
              </button>

              <p style={{ textAlign: 'center', fontSize: 13, marginTop: 14, marginBottom: 0, color: '#475569' }}>
                Уже есть аккаунт?{' '}
                <a href="#" onClick={(e) => { e.preventDefault(); setError(''); setInfoMsg(''); setAuthFieldErrors({}); setGuestView('login'); }} style={{ color: '#0d9488', fontWeight: 600, textDecoration: 'none' }}>
                  Войти
                </a>
              </p>
            </form>
          )}

          {guestView === 'verify_email' && (
            <form onSubmit={handleVerifyEmail} noValidate>
              <h2 style={{ margin: '4px 0 6px' }}>Подтверждение Email</h2>
              <p style={{ color: '#64748b', fontSize: 13, margin: '0 0 14px' }}>
                Введите 6-значный код, отправленный на <strong>{email2FAMasked || verifyEmailAddr}</strong>
              </p>
              {infoMsg && <div style={{ background: '#f0fdf4', border: '1px solid #86efac', borderLeft: '4px solid #16a34a', color: '#166534', padding: '10px 12px', borderRadius: 8, marginBottom: 12, fontSize: 13 }}>✓ {infoMsg}</div>}
              {error && <div style={{ background: '#fef2f2', border: '1px solid #fca5a5', borderLeft: '4px solid #dc2626', color: '#991b1b', padding: '10px 12px', borderRadius: 8, marginBottom: 12, fontSize: 13 }}>⚠ {error}</div>}

              <input
                placeholder="6-значный код"
                maxLength={6}
                value={verifyEmailCode}
                onChange={(e) => setVerifyEmailCode(e.target.value.replace(/\D/g, ''))}
                style={inputStyle(false, { padding: 12, textAlign: 'center', fontSize: 22, letterSpacing: 6, fontWeight: 700, marginBottom: 12 })}
              />
              <button type="submit" style={{ width: '100%', padding: 12, background: '#0d9488', color: '#fff', border: 'none', borderRadius: 8, cursor: 'pointer', fontWeight: 700, fontSize: 14 }}>
                Подтвердить Email
              </button>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 12, fontSize: 12.5 }}>
                <button type="button" onClick={() => resendCode(verifyEmailAddr, 'register')} style={{ border: 'none', background: 'transparent', color: '#0d9488', cursor: 'pointer', fontWeight: 600, padding: 0 }}>
                  Отправить код повторно
                </button>
                <button type="button" onClick={() => setGuestView('login')} style={{ border: 'none', background: 'transparent', color: '#64748b', cursor: 'pointer', padding: 0 }}>
                  Вернуться ко входу
                </button>
              </div>
            </form>
          )}
        </div>
      </div>
    );
  }

  // =========================================================================
  // AUTHENTICATED SITUATIONAL CENTER DASHBOARD
  // =========================================================================
  const filteredPubs = pubs.filter((p) => {
    const matchStatus = pubStatusFilter === 'all' || p.status === pubStatusFilter;
    const q = pubSearch.toLowerCase();
    return matchStatus && (!q || p.title.toLowerCase().includes(q) || p.content.toLowerCase().includes(q) || p.source_name.toLowerCase().includes(q));
  });

  const navItems = [
    { id: 'dashboard', label: 'Дашборд и графики' },
    { id: 'publications', label: 'Публикации', badge: stats?.pending || 0 },
    { id: 'sources', label: 'Источники СМИ' },
    { id: 'incidents', label: 'Инциденты', badge: stats?.open_incidents || 0 },
    { id: 'rules', label: 'Правила и анализ' },
    ...(user?.role === 'admin' ? [
      { id: 'requests', label: 'Заявки', badge: requests.length || stats?.pending_requests || 0 },
      { id: 'users', label: 'Пользователи' },
      { id: 'audit', label: 'Журнал аудита' },
    ] : []),
    { id: 'profile', label: 'Профиль и Email 2FA' },
  ];

  const totalP = stats?.total_publications || 0;
  const totalRoles = (stats?.users_by_role?.admin || 0) + (stats?.users_by_role?.verifier || 0) + (stats?.users_by_role?.editor || 0);
  const maxSrcTotal = Math.max(1, ...(stats?.by_source || []).map((s) => s.total));
  const roleInfo = ROLE_META[user?.role] || { label: user?.role, bg: '#e2e8f0', color: '#0f172a' };

  return (
    <div style={{ display: 'flex', minHeight: '100vh', background: '#f1f5f9' }}>
      <ToastContainer toasts={toasts} onDismiss={dismissToast} />

      {/* Sidebar */}
      <aside style={{ width: 255, background: '#0f172a', color: '#e2e8f0', display: 'flex', flexDirection: 'column', justifyContent: 'space-between', flexShrink: 0, position: 'sticky', top: 0, height: '100vh', overflowY: 'auto', boxSizing: 'border-box' }}>
        <div>
          <div style={{ padding: '20px 20px 16px', borderBottom: '1px solid #1e293b' }}>
            <div style={{ fontSize: 18, fontWeight: 800, color: '#fff' }}>MediaGuard</div>
            <div style={{ fontSize: 11, color: '#5eead4', marginTop: 2 }}>Ситуационный центр СМИ</div>
          </div>
          <nav style={{ padding: '12px 10px', display: 'grid', gap: 4 }}>
            {navItems.map((item) => {
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => { setTab(item.id); setActionBanner(null); }}
                  style={{
                    display: 'flex', justifyContent: 'space-between', alignItems: 'center',
                    padding: '10px 12px', border: 'none', borderRadius: 8, cursor: 'pointer', textAlign: 'left', fontSize: 13.5,
                    background: active ? '#0d9488' : 'transparent',
                    color: active ? '#fff' : '#cbd5e1',
                    fontWeight: active ? 600 : 400,
                  }}
                >
                  <span>{item.label}</span>
                  {item.badge > 0 && (
                    <span style={{ background: active ? 'rgba(255,255,255,0.22)' : '#dc2626', color: '#fff', padding: '1px 7px', borderRadius: 999, fontSize: 11, fontWeight: 700 }}>
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        <div style={{ padding: 16, borderTop: '1px solid #1e293b', fontSize: 12 }}>
          <div style={{ color: '#fff', fontWeight: 600, overflow: 'hidden', textOverflow: 'ellipsis' }}>{user?.username}</div>
          <div style={{ color: '#94a3b8', fontSize: 11, overflow: 'hidden', textOverflow: 'ellipsis', marginBottom: 8 }}>{user?.email}</div>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 10 }}>
            <Badge label={roleInfo.label} bg={roleInfo.bg} color={roleInfo.color} />
            {user?.email_2fa_enabled && <Badge label="Email 2FA ✓" bg="#064e3b" color="#6ee7b7" />}
          </div>
          <button onClick={() => logout(true)} style={{ width: '100%', padding: '8px 12px', background: '#1e293b', color: '#f8fafc', border: '1px solid #334155', borderRadius: 6, cursor: 'pointer', fontSize: 12 }}>
            Выйти
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <main style={{ flex: 1, padding: '24px 30px', maxWidth: 1200, minWidth: 0 }}>
        {actionBanner && (() => {
          const st = TOAST_STYLES[actionBanner.type] || TOAST_STYLES.info;
          return (
            <div style={{ background: st.bg, border: `1px solid ${st.border}`, borderLeft: `5px solid ${st.border}`, borderRadius: 10, padding: '12px 16px', marginBottom: 18, display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
              <div>
                <div style={{ fontSize: 13.5, fontWeight: 700, color: st.titleColor }}>{actionBanner.title}</div>
                {actionBanner.detail && <div style={{ fontSize: 12.5, color: '#334155', marginTop: 2 }}>{actionBanner.detail}</div>}
              </div>
              <button type="button" onClick={() => setActionBanner(null)} style={{ border: 'none', background: 'transparent', color: '#64748b', cursor: 'pointer', fontSize: 18 }}>×</button>
            </div>
          );
        })()}

        {/* TAB 1: DASHBOARD */}
        {tab === 'dashboard' && stats && (
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 16 }}>
              <h2 style={{ margin: 0, fontSize: 22 }}>Ситуационный центр — аналитика и статистика</h2>
              {(user?.role === 'admin' || user?.role === 'verifier') && (
                <div style={{ display: 'flex', gap: 8 }}>
                  <button type="button" onClick={syncRSS} disabled={rssSyncing} style={{ padding: '8px 14px', background: '#0d9488', color: '#fff', border: 'none', borderRadius: 8, cursor: 'pointer', fontSize: 12.5, fontWeight: 600 }}>
                    {rssSyncing ? 'Синхронизация RSS...' : 'Обновить RSS-ленты'}
                  </button>
                  <button type="button" onClick={() => downloadFile('/reports/export', 'media_security_report.csv', 'CSV-отчёт')} style={{ padding: '8px 14px', background: '#0f172a', color: '#fff', border: 'none', borderRadius: 8, cursor: 'pointer', fontSize: 12.5, fontWeight: 600 }}>
                    Экспорт CSV
                  </button>
                </div>
              )}
            </div>

            {alerts.length > 0 && user?.role === 'admin' && (
              <div style={{ background: '#fef2f2', border: '1px solid #fca5a5', borderLeft: '5px solid #dc2626', borderRadius: 10, padding: '12px 16px', marginBottom: 18 }}>
                <strong style={{ color: '#991b1b', fontSize: 13.5 }}>⚠ Предупреждения безопасности ({alerts.length}):</strong>
                {alerts.map((a, idx) => (
                  <div key={idx} style={{ fontSize: 12.5, color: '#7f1d1d', marginTop: 4 }}>• <strong>{a.type}:</strong> {a.message}</div>
                ))}
              </div>
            )}

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: 14, marginBottom: 20 }}>
              {[
                ['Публикаций', stats.total_publications, '#0f172a'],
                ['Верифицировано', stats.verified, '#16a34a'],
                ['Фейков', stats.fake, '#dc2626'],
                ['Инцидентов', stats.open_incidents, '#ea580c'],
                ['В карантине', stats.quarantined, '#7c3aed'],
                ['Нарушений SHA-256', stats.integrity_broken, stats.integrity_broken > 0 ? '#dc2626' : '#16a34a'],
              ].map(([label, val, color]) => (
                <div key={label} style={{ background: '#fff', padding: 16, borderRadius: 12, boxShadow: '0 1px 3px rgba(0,0,0,0.06)' }}>
                  <div style={{ fontSize: 12, color: '#64748b' }}>{label}</div>
                  <div style={{ fontSize: 28, fontWeight: 800, color, marginTop: 4 }}>{val}</div>
                </div>
              ))}
            </div>

            {/* 3 Charts Grid (matching RGR_TMP: By Day, By Status, Users by Role) */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(310px, 1fr))', gap: 16, marginBottom: 18 }}>
              <div style={{ background: '#fff', padding: 20, borderRadius: 12, boxShadow: '0 1px 3px rgba(0,0,0,0.06)' }}>
                <h3 style={{ margin: '0 0 10px', fontSize: 15.5 }}>Динамика за 7 дней</h3>
                <ActivityBarChart data={stats.activity_by_day} />
              </div>
              <div style={{ background: '#fff', padding: 20, borderRadius: 12, boxShadow: '0 1px 3px rgba(0,0,0,0.06)' }}>
                <h3 style={{ margin: '0 0 12px', fontSize: 15.5 }}>Публикации по статусам</h3>
                <DonutChart
                  total={totalP}
                  subtitle="публикаций"
                  segments={[
                    { label: 'Верифицировано', value: stats.verified, color: '#16a34a' },
                    { label: 'Фейки', value: stats.fake, color: '#dc2626' },
                    { label: 'Спорные', value: stats.disputed, color: '#ea580c' },
                    { label: 'На проверке', value: stats.pending, color: '#f59e0b' },
                  ]}
                />
              </div>
              <div style={{ background: '#fff', padding: 20, borderRadius: 12, boxShadow: '0 1px 3px rgba(0,0,0,0.06)' }}>
                <h3 style={{ margin: '0 0 12px', fontSize: 15.5 }}>Пользователи по ролям</h3>
                <DonutChart
                  total={totalRoles}
                  subtitle="активных"
                  segments={[
                    { label: 'Администраторы', value: stats.users_by_role?.admin || 0, color: '#0d9488' },
                    { label: 'Верификаторы', value: stats.users_by_role?.verifier || 0, color: '#2563eb' },
                    { label: 'Редакторы', value: stats.users_by_role?.editor || 0, color: '#6366f1' },
                  ]}
                />
              </div>
            </div>

            <div style={{ background: '#fff', padding: 20, borderRadius: 12, boxShadow: '0 1px 3px rgba(0,0,0,0.06)' }}>
              <h3 style={{ margin: '0 0 14px', fontSize: 15.5 }}>Активность и достоверность по источникам СМИ</h3>
              {(stats.by_source || []).slice(0, 8).map((s) => (
                <div key={s.name} style={{ marginBottom: 11 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 13, marginBottom: 4 }}>
                    <span><strong>{s.name}</strong> {s.quarantined ? <Badge label="Карантин" bg="#fee2e2" color="#991b1b" /> : null} · доверие {s.trust_score}/100</span>
                    <span>Всего: {s.total} (вер.: {s.verified}, фейков: {s.fake})</span>
                  </div>
                  <div style={{ height: 9, background: '#e2e8f0', borderRadius: 999, overflow: 'hidden', display: 'flex' }}>
                    <div style={{ width: `${(s.verified / maxSrcTotal) * 100}%`, background: '#16a34a' }} />
                    <div style={{ width: `${(s.fake / maxSrcTotal) * 100}%`, background: '#dc2626' }} />
                    <div style={{ width: `${((s.total - s.verified - s.fake) / maxSrcTotal) * 100}%`, background: '#f59e0b' }} />
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* TAB 2: PUBLICATIONS */}
        {tab === 'publications' && (
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 14 }}>
              <h2 style={{ margin: 0, fontSize: 22 }}>Реестр публикаций и контроль SHA-256</h2>
              <Badge label={`Режим: ${roleInfo.label}`} bg={roleInfo.bg} color={roleInfo.color} />
            </div>

            <form onSubmit={savePub} noValidate style={{ background: '#fff', padding: 18, borderRadius: 12, marginBottom: 18, display: 'grid', gap: 10, boxShadow: '0 1px 3px rgba(0,0,0,0.06)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <strong style={{ fontSize: 15 }}>{editingPubId ? 'Редактирование публикации' : 'Добавить публикацию на проверку'}</strong>
                {editingPubId && (
                  <button type="button" onClick={() => { setEditingPubId(null); setNewPub({ title: '', content: '', source_url: '', source_id: '' }); }} style={{ border: 'none', background: 'transparent', color: '#dc2626', cursor: 'pointer', fontSize: 12.5, fontWeight: 600 }}>
                    Отменить редактирование
                  </button>
                )}
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 10 }}>
                <div>
                  <input placeholder="Заголовок публикации (от 5 символов)" value={newPub.title} onChange={(e) => { setNewPub({ ...newPub, title: e.target.value }); setPubErrors((p) => ({ ...p, title: '' })); }} style={inputStyle(!!pubErrors.title)} />
                  <FieldError msg={pubErrors.title} />
                </div>
                <select value={newPub.source_id} onChange={(e) => setNewPub({ ...newPub, source_id: e.target.value })} style={inputStyle(false)}>
                  <option value="">Выберите источник СМИ (опционально)</option>
                  {sources.map((s) => <option key={s.id} value={s.id}>{s.name} ({s.trust_score}/100)</option>)}
                </select>
              </div>
              <div>
                <textarea placeholder="Текст публикации (от 15 символов)" value={newPub.content} onChange={(e) => { setNewPub({ ...newPub, content: e.target.value }); setPubErrors((p) => ({ ...p, content: '' })); }} style={inputStyle(!!pubErrors.content, { minHeight: 72, fontFamily: 'inherit' })} />
                <FieldError msg={pubErrors.content} />
              </div>
              <div style={{ display: 'flex', gap: 10, alignItems: 'flex-start' }}>
                <div style={{ flex: 1 }}>
                  <input placeholder="URL источника (https://...)" value={newPub.source_url} onChange={(e) => { setNewPub({ ...newPub, source_url: e.target.value }); setPubErrors((p) => ({ ...p, source_url: '' })); }} style={inputStyle(!!pubErrors.source_url)} />
                  <FieldError msg={pubErrors.source_url} />
                </div>
                <button type="submit" style={{ padding: '10px 18px', background: '#0d9488', color: '#fff', border: 'none', borderRadius: 8, cursor: 'pointer', fontWeight: 600, whiteSpace: 'nowrap' }}>
                  {editingPubId ? 'Сохранить изменения' : 'Отправить на проверку'}
                </button>
              </div>
            </form>

            <div style={{ display: 'flex', gap: 8, marginBottom: 14, flexWrap: 'wrap' }}>
              <input placeholder="Поиск по заголовку, тексту или источнику..." value={pubSearch} onChange={(e) => setPubSearch(e.target.value)} style={{ flex: 1, minWidth: 220, padding: 9, border: '1px solid #cbd5e1', borderRadius: 8, background: '#fff' }} />
              {['all', 'pending', 'verified', 'fake', 'disputed'].map((st) => (
                <button key={st} onClick={() => setPubStatusFilter(st)} style={{ padding: '8px 13px', borderRadius: 8, border: '1px solid #cbd5e1', cursor: 'pointer', background: pubStatusFilter === st ? '#0f172a' : '#fff', color: pubStatusFilter === st ? '#fff' : '#334155', fontSize: 13 }}>
                  {st === 'all' ? 'Все' : STATUS_META[st]?.label}
                </button>
              ))}
            </div>

            {filteredPubs.map((p) => {
              const sm = STATUS_META[p.status] || STATUS_META.pending;
              const hl = highlights[p.id];
              const hlSt = hl ? (HIGHLIGHT_STYLES[hl.type] || HIGHLIGHT_STYLES.updated) : null;
              return (
                <div key={p.id} style={{ background: hlSt ? hlSt.bg : '#fff', padding: 18, borderRadius: 12, marginBottom: 12, boxShadow: '0 1px 3px rgba(0,0,0,0.06)', borderLeft: `5px solid ${!p.integrity_valid ? '#dc2626' : sm.border}` }}>
                  {hl && <div style={{ display: 'inline-block', marginBottom: 6, padding: '2px 9px', borderRadius: 6, background: hlSt.badgeBg, color: hlSt.badgeColor, fontSize: 12, fontWeight: 700 }}>{hl.label}</div>}
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 6 }}>
                    <strong style={{ fontSize: 15.5 }}>{p.title}</strong>
                    <div style={{ display: 'flex', gap: 6 }}>
                      <Badge label={sm.label} bg={sm.bg} color={sm.color} />
                      <Badge label={`Риск: ${p.risk_score}%`} bg={p.risk_score >= 67 ? '#fee2e2' : p.risk_score >= 34 ? '#fef3c7' : '#dcfce7'} color={p.risk_score >= 67 ? '#991b1b' : p.risk_score >= 34 ? '#92400e' : '#166534'} />
                    </div>
                  </div>
                  <p style={{ fontSize: 13.5, color: '#334155', margin: '6px 0 10px' }}>{p.content}</p>
                  <div style={{ fontSize: 12, color: '#64748b', marginBottom: 10 }}>
                    Источник: <strong>{p.source_name}</strong> · SHA-256: <code>{p.content_hash.slice(0, 16)}...</code> ·{' '}
                    {p.integrity_valid ? <span style={{ color: '#16a34a', fontWeight: 600 }}>Целостность OK</span> : <span style={{ color: '#dc2626', fontWeight: 700 }}>НАРУШЕНА ЦЕЛОСТНОСТЬ!</span>}
                  </div>
                  <div style={{ display: 'flex', gap: 7, flexWrap: 'wrap', alignItems: 'center' }}>
                    {(user?.role === 'admin' || user?.role === 'verifier') && (
                      <>
                        <button type="button" onClick={() => verifyPub(p, 'verified')} style={{ padding: '6px 11px', background: '#16a34a', color: '#fff', border: 'none', borderRadius: 6, cursor: 'pointer', fontSize: 12, fontWeight: 600 }}>Верифицировать</button>
                        <button type="button" onClick={() => verifyPub(p, 'fake')} style={{ padding: '6px 11px', background: '#dc2626', color: '#fff', border: 'none', borderRadius: 6, cursor: 'pointer', fontSize: 12, fontWeight: 600 }}>Фейк</button>
                        <button type="button" onClick={() => verifyPub(p, 'disputed')} style={{ padding: '6px 11px', background: '#d97706', color: '#fff', border: 'none', borderRadius: 6, cursor: 'pointer', fontSize: 12, fontWeight: 600 }}>Спорно</button>
                      </>
                    )}
                    <button type="button" onClick={() => triggerPanicAlert(p)} style={{ padding: '6px 11px', background: '#fff1f2', color: '#be123c', border: '1px solid #fda4af', borderRadius: 6, cursor: 'pointer', fontSize: 12, fontWeight: 700 }}>
                      🚨 Тревога
                    </button>
                    <button type="button" onClick={() => { setEditingPubId(p.id); setNewPub({ title: p.title, content: p.content, source_url: p.source_url, source_id: p.source_id || '' }); window.scrollTo({ top: 0, behavior: 'smooth' }); }} style={{ padding: '6px 11px', background: '#f1f5f9', color: '#334155', border: '1px solid #cbd5e1', borderRadius: 6, cursor: 'pointer', fontSize: 12 }}>
                      Редактировать
                    </button>
                    <button type="button" onClick={() => loadVersions(p.id)} style={{ padding: '6px 11px', background: '#f8fafc', color: '#475569', border: '1px solid #cbd5e1', borderRadius: 6, cursor: 'pointer', fontSize: 12 }}>
                      История SHA-256
                    </button>
                    {user?.role === 'admin' && (
                      confirmDeleteId === p.id ? (
                        <span style={{ display: 'inline-flex', gap: 5, alignItems: 'center', background: '#fef2f2', padding: '2px 8px', borderRadius: 6, border: '1px solid #fca5a5' }}>
                          <span style={{ fontSize: 12, color: '#991b1b', fontWeight: 600 }}>Удалить?</span>
                          <button type="button" onClick={() => deletePub(p)} style={{ padding: '3px 8px', background: '#dc2626', color: '#fff', border: 'none', borderRadius: 4, cursor: 'pointer', fontSize: 11.5 }}>Да</button>
                          <button type="button" onClick={() => setConfirmDeleteId(null)} style={{ padding: '3px 8px', background: '#fff', border: '1px solid #cbd5e1', borderRadius: 4, cursor: 'pointer', fontSize: 11.5 }}>Нет</button>
                        </span>
                      ) : (
                        <button type="button" onClick={() => setConfirmDeleteId(p.id)} style={{ padding: '6px 11px', background: '#fee2e2', color: '#991b1b', border: 'none', borderRadius: 6, cursor: 'pointer', fontSize: 12, fontWeight: 600 }}>Удалить</button>
                      )
                    )}
                  </div>
                  {versionsMap[p.id] && (
                    <div style={{ marginTop: 10, padding: 10, background: '#f8fafc', borderRadius: 8, border: '1px solid #e2e8f0', fontSize: 12 }}>
                      <strong>Цепочка версий SHA-256:</strong>
                      {versionsMap[p.id].map((v) => (
                        <div key={v.id} style={{ marginTop: 4, color: '#475569' }}>
                          {new Date(v.created_at).toLocaleString()} · <strong>{v.action}</strong> ({v.actor}) · <code>{v.version_hash.slice(0, 16)}...</code>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {/* TAB 3: SOURCES */}
        {tab === 'sources' && (
          <div>
            <h2 style={{ marginTop: 0, fontSize: 22 }}>Источники СМИ и карантин</h2>
            {(user?.role === 'admin' || user?.role === 'verifier') && (
              <form onSubmit={createSource} noValidate style={{ background: '#fff', padding: 18, borderRadius: 12, marginBottom: 18, boxShadow: '0 1px 3px rgba(0,0,0,0.06)' }}>
                <div style={{ fontWeight: 600, fontSize: 15, marginBottom: 10 }}>Добавить источник СМИ</div>
                <div style={{ display: 'grid', gridTemplateColumns: '1.3fr 1.2fr 1fr 0.8fr 1.5fr auto', gap: 8, alignItems: 'start' }}>
                  <div>
                    <input placeholder="Название" value={newSource.name} onChange={(e) => setNewSource({ ...newSource, name: e.target.value })} style={inputStyle(!!sourceErrors.name)} />
                    <FieldError msg={sourceErrors.name} />
                  </div>
                  <div>
                    <input placeholder="Домен (lenta.ru)" value={newSource.domain} onChange={(e) => setNewSource({ ...newSource, domain: e.target.value })} style={inputStyle(!!sourceErrors.domain)} />
                    <FieldError msg={sourceErrors.domain} />
                  </div>
                  <input placeholder="Категория" value={newSource.category} onChange={(e) => setNewSource({ ...newSource, category: e.target.value })} style={inputStyle(false)} />
                  <input type="number" min="0" max="100" value={newSource.trust_score} onChange={(e) => setNewSource({ ...newSource, trust_score: e.target.value })} style={inputStyle(!!sourceErrors.trust_score)} />
                  <input placeholder="RSS URL (опционально)" value={newSource.rss_url} onChange={(e) => setNewSource({ ...newSource, rss_url: e.target.value })} style={inputStyle(!!sourceErrors.rss_url)} />
                  <button type="submit" style={{ padding: '10px 15px', background: '#0d9488', color: '#fff', border: 'none', borderRadius: 8, cursor: 'pointer', fontWeight: 600 }}>Добавить</button>
                </div>
              </form>
            )}
            <div style={{ background: '#fff', padding: 20, borderRadius: 12, boxShadow: '0 1px 3px rgba(0,0,0,0.06)', overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13.5 }}>
                <thead>
                  <tr style={{ textAlign: 'left', borderBottom: '1px solid #e2e8f0', color: '#64748b', fontSize: 12 }}>
                    <th style={{ paddingBottom: 10 }}>Источник</th>
                    <th>Домен</th>
                    <th>Категория</th>
                    <th>Доверие</th>
                    <th>Статус</th>
                    <th>Действия</th>
                  </tr>
                </thead>
                <tbody>
                  {sources.map((s) => (
                    <tr key={s.id} style={{ borderBottom: '1px solid #f1f5f9' }}>
                      <td style={{ padding: '10px 4px', fontWeight: 600 }}>{s.name}</td>
                      <td><code>{s.domain}</code></td>
                      <td>{s.category}</td>
                      <td>
                        {(user?.role === 'admin' || user?.role === 'verifier') ? (
                          <input type="number" min="0" max="100" defaultValue={s.trust_score} onBlur={(e) => { const v = Math.max(0, Math.min(100, Number(e.target.value))); if (!Number.isNaN(v) && v !== s.trust_score) updateSource(s, { trust_score: v }); }} style={{ width: 62, padding: '4px 6px', border: '1px solid #cbd5e1', borderRadius: 5 }} />
                        ) : `${s.trust_score}/100`}
                      </td>
                      <td><Badge label={s.quarantined ? 'В карантине' : 'Активен'} bg={s.quarantined ? '#fee2e2' : '#dcfce7'} color={s.quarantined ? '#991b1b' : '#166534'} /></td>
                      <td style={{ display: 'flex', gap: 6, padding: '8px 0' }}>
                        {(user?.role === 'admin' || user?.role === 'verifier') && (
                          <button type="button" onClick={() => updateSource(s, { quarantined: !s.quarantined })} style={{ padding: '5px 10px', border: '1px solid #cbd5e1', borderRadius: 6, background: '#fff', cursor: 'pointer', fontSize: 12 }}>
                            {s.quarantined ? 'Снять карантин' : 'В карантин'}
                          </button>
                        )}
                        {user?.role === 'admin' && (
                          <button type="button" onClick={() => deleteSource(s)} style={{ padding: '5px 10px', border: 'none', borderRadius: 6, background: '#fee2e2', color: '#991b1b', cursor: 'pointer', fontSize: 12, fontWeight: 600 }}>Удалить</button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* TAB 4: INCIDENTS */}
        {tab === 'incidents' && (
          <div>
            <h2 style={{ marginTop: 0, fontSize: 22 }}>Инциденты информационной безопасности</h2>
            {(user?.role === 'admin' || user?.role === 'verifier') && (
              <form onSubmit={createIncident} style={{ background: '#fff', padding: 18, borderRadius: 12, marginBottom: 18, display: 'grid', gridTemplateColumns: '2fr 1fr 1fr auto', gap: 10, boxShadow: '0 1px 3px rgba(0,0,0,0.06)' }}>
                <input placeholder="Описание инцидента..." value={newIncident.title} onChange={(e) => setNewIncident({ ...newIncident, title: e.target.value })} style={inputStyle(false)} />
                <select value={newIncident.severity} onChange={(e) => setNewIncident({ ...newIncident, severity: e.target.value })} style={inputStyle(false)}>
                  <option value="critical">Критический</option>
                  <option value="high">Высокий</option>
                  <option value="medium">Средний</option>
                  <option value="low">Низкий</option>
                </select>
                <select value={newIncident.publication_id} onChange={(e) => setNewIncident({ ...newIncident, publication_id: e.target.value })} style={inputStyle(false)}>
                  <option value="">Без привязки к статье</option>
                  {pubs.map((p) => <option key={p.id} value={p.id}>{p.title.slice(0, 40)}</option>)}
                </select>
                <button type="submit" style={{ padding: '10px 16px', background: '#dc2626', color: '#fff', border: 'none', borderRadius: 8, cursor: 'pointer', fontWeight: 600 }}>Создать</button>
              </form>
            )}

            {incidents.map((inc) => {
              const sm = INC_STATUS_META[inc.status] || INC_STATUS_META.open;
              const sv = SEV_META[inc.severity] || SEV_META.high;
              return (
                <div key={inc.id} style={{ background: '#fff', padding: 18, borderRadius: 12, marginBottom: 14, boxShadow: '0 1px 3px rgba(0,0,0,0.06)', borderLeft: `5px solid ${inc.status === 'resolved' ? '#16a34a' : '#dc2626'}` }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 6 }}>
                    <strong style={{ fontSize: 15.5 }}>{inc.title}</strong>
                    <div style={{ display: 'flex', gap: 6 }}>
                      <Badge label={sv.label} bg={sv.bg} color={sv.color} />
                      <Badge label={sm.label} bg={sm.bg} color={sm.color} />
                    </div>
                  </div>
                  <div style={{ fontSize: 12.5, color: '#64748b', marginBottom: 10 }}>
                    Публикация: <strong>{inc.publication_title}</strong> · Ответственный: {inc.assignee} · {new Date(inc.created_at).toLocaleString()}
                  </div>
                  {(user?.role === 'admin' || user?.role === 'verifier') && (
                    <div style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
                      <button type="button" onClick={() => updateIncident(inc, 'investigating')} style={{ padding: '5px 12px', background: '#fef3c7', color: '#92400e', border: 'none', borderRadius: 6, cursor: 'pointer', fontSize: 12, fontWeight: 600 }}>В расследование</button>
                      <button type="button" onClick={() => updateIncident(inc, 'resolved')} style={{ padding: '5px 12px', background: '#16a34a', color: '#fff', border: 'none', borderRadius: 6, cursor: 'pointer', fontSize: 12, fontWeight: 600 }}>✓ Решено</button>
                    </div>
                  )}
                  <div style={{ background: '#f8fafc', padding: 10, borderRadius: 8, border: '1px solid #e2e8f0' }}>
                    <div style={{ fontSize: 12, fontWeight: 600, color: '#475569', marginBottom: 6 }}>Комментарии ({(inc.comments || []).length}):</div>
                    {(inc.comments || []).map((c) => (
                      <div key={c.id} style={{ fontSize: 12.5, padding: '4px 0', borderBottom: '1px solid #e2e8f0' }}>
                        <strong>{c.author_email}:</strong> {c.body}
                      </div>
                    ))}
                    <div style={{ display: 'flex', gap: 8, marginTop: 8 }}>
                      <input placeholder="Добавить комментарий к расследованию..." value={commentDraft[inc.id] || ''} onChange={(e) => setCommentDraft((p) => ({ ...p, [inc.id]: e.target.value }))} style={inputStyle(false, { padding: 7 })} />
                      <button type="button" onClick={() => addIncidentComment(inc.id)} style={{ padding: '7px 14px', background: '#0f172a', color: '#fff', border: 'none', borderRadius: 6, cursor: 'pointer', fontSize: 12, fontWeight: 600 }}>Отправить</button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {/* TAB 5: RULES & EXPRESS ANALYZER */}
        {tab === 'rules' && (
          <div style={{ display: 'grid', gap: 18 }}>
            <h2 style={{ margin: 0, fontSize: 22 }}>Экспресс-анализатор и правила детекции</h2>
            <form onSubmit={runAnalyze} style={{ background: '#fff', padding: 18, borderRadius: 12, display: 'grid', gap: 10, boxShadow: '0 1px 3px rgba(0,0,0,0.06)' }}>
              <strong style={{ fontSize: 15 }}>Проверить текст и URL на признаки дезинформации</strong>
              <input placeholder="Заголовок материала" value={analyzeForm.title} onChange={(e) => setAnalyzeForm({ ...analyzeForm, title: e.target.value })} style={inputStyle(false)} />
              <textarea placeholder="Текст новости" value={analyzeForm.content} onChange={(e) => setAnalyzeForm({ ...analyzeForm, content: e.target.value })} style={inputStyle(false, { minHeight: 70, fontFamily: 'inherit' })} />
              <div style={{ display: 'flex', gap: 10 }}>
                <input placeholder="URL источника (https://...)" value={analyzeForm.source_url} onChange={(e) => setAnalyzeForm({ ...analyzeForm, source_url: e.target.value })} style={inputStyle(false)} />
                <button type="submit" style={{ padding: '10px 18px', background: '#0d9488', color: '#fff', border: 'none', borderRadius: 8, cursor: 'pointer', fontWeight: 600, whiteSpace: 'nowrap' }}>Оценить риск</button>
              </div>
              {analyzeResult && (
                <div style={{ background: '#f8fafc', border: '1px solid #cbd5e1', borderRadius: 10, padding: 14, fontSize: 13 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                    <strong>{analyzeResult.verdict}</strong>
                    <Badge label={`Риск: ${analyzeResult.risk_score}%`} bg={analyzeResult.risk_score >= 67 ? '#fee2e2' : analyzeResult.risk_score >= 34 ? '#fef3c7' : '#dcfce7'} color={analyzeResult.risk_score >= 67 ? '#991b1b' : analyzeResult.risk_score >= 34 ? '#92400e' : '#166534'} />
                  </div>
                  <div>Источник: <strong>{analyzeResult.source_name}</strong> (доверие {analyzeResult.trust_score}/100)</div>
                  {(analyzeResult.reasons || []).map((r, i) => <div key={i} style={{ marginTop: 4, color: '#475569' }}>• {r}</div>)}
                </div>
              )}
            </form>

            <div style={{ background: '#fff', padding: 18, borderRadius: 12, boxShadow: '0 1px 3px rgba(0,0,0,0.06)' }}>
              <strong style={{ fontSize: 15, display: 'block', marginBottom: 12 }}>Словарь маркеров дезинформации</strong>
              {(user?.role === 'admin' || user?.role === 'verifier') && (
                <form onSubmit={createRule} style={{ display: 'grid', gridTemplateColumns: '1.3fr 0.6fr 2fr auto', gap: 8, marginBottom: 14 }}>
                  <input placeholder="Ключевая фраза" value={newRule.keyword} onChange={(e) => setNewRule({ ...newRule, keyword: e.target.value })} style={inputStyle(false)} />
                  <input type="number" min="1" max="50" value={newRule.weight} onChange={(e) => setNewRule({ ...newRule, weight: e.target.value })} style={inputStyle(false)} />
                  <input placeholder="Пояснение" value={newRule.description} onChange={(e) => setNewRule({ ...newRule, description: e.target.value })} style={inputStyle(false)} />
                  <button type="submit" style={{ padding: '9px 14px', background: '#0f172a', color: '#fff', border: 'none', borderRadius: 8, cursor: 'pointer', fontWeight: 600 }}>Добавить</button>
                </form>
              )}
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
                <thead>
                  <tr style={{ textAlign: 'left', borderBottom: '1px solid #e2e8f0', color: '#64748b' }}>
                    <th style={{ paddingBottom: 8 }}>Маркер</th>
                    <th>Штраф</th>
                    <th>Описание</th>
                    <th>Статус</th>
                  </tr>
                </thead>
                <tbody>
                  {rules.map((r) => (
                    <tr key={r.id} style={{ borderBottom: '1px solid #f1f5f9' }}>
                      <td style={{ padding: '8px 0', fontWeight: 600 }}>{r.keyword}</td>
                      <td>+{r.weight}</td>
                      <td>{r.description}</td>
                      <td>
                        <button type="button" onClick={async () => { await api(`/rules/${r.id}/toggle`, { method: 'PATCH' }); loadData(); }} style={{ padding: '3px 10px', borderRadius: 999, border: 'none', cursor: 'pointer', fontSize: 12, fontWeight: 600, background: r.enabled ? '#dcfce7' : '#f1f5f9', color: r.enabled ? '#166534' : '#64748b' }}>
                          {r.enabled ? 'Активно' : 'Выключено'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* TAB 6: ADMIN REQUESTS (like RGR_TMP "Заявки на регистрацию") */}
        {tab === 'requests' && user?.role === 'admin' && (
          <div>
            <h2 style={{ marginTop: 0, fontSize: 22 }}>Заявки на регистрацию ({requests.length})</h2>
            <div style={{ background: '#fff', padding: 20, borderRadius: 12, boxShadow: '0 1px 3px rgba(0,0,0,0.06)' }}>
              {requests.length === 0 ? (
                <div style={{ textAlign: 'center', padding: 32, color: '#64748b', fontSize: 14 }}>Новых заявок на одобрение нет.</div>
              ) : (
                <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13.5 }}>
                  <thead>
                    <tr style={{ textAlign: 'left', borderBottom: '1px solid #e2e8f0', color: '#64748b', fontSize: 12 }}>
                      <th style={{ paddingBottom: 10 }}>Логин</th>
                      <th>Email</th>
                      <th>Статус Email</th>
                      <th>Назначить роль</th>
                      <th>Действия</th>
                    </tr>
                  </thead>
                  <tbody>
                    {requests.map((r) => {
                      const sm = USER_STATUS_META[r.status] || USER_STATUS_META.pending_approval;
                      return (
                        <tr key={r.id} style={{ borderBottom: '1px solid #f1f5f9' }}>
                          <td style={{ padding: '10px 4px', fontWeight: 600 }}>{r.username}</td>
                          <td>{r.email}</td>
                          <td><Badge label={r.email_verified ? '✓ Email подтверждён' : sm.label} bg={r.email_verified ? '#dcfce7' : '#fef3c7'} color={r.email_verified ? '#166534' : '#92400e'} /></td>
                          <td>
                            <select value={approveRoleMap[r.id] || 'editor'} onChange={(e) => setApproveRoleMap((p) => ({ ...p, [r.id]: e.target.value }))} style={{ padding: '5px 8px', border: '1px solid #cbd5e1', borderRadius: 6 }}>
                              <option value="editor">Редактор (editor)</option>
                              <option value="verifier">Верификатор (verifier)</option>
                              <option value="admin">Администратор (admin)</option>
                            </select>
                          </td>
                          <td style={{ display: 'flex', gap: 6, padding: '8px 0' }}>
                            <button type="button" onClick={() => approveRequest(r)} style={{ padding: '6px 12px', background: '#16a34a', color: '#fff', border: 'none', borderRadius: 6, cursor: 'pointer', fontSize: 12, fontWeight: 600 }}>Одобрить</button>
                            <button type="button" onClick={() => deleteUser(r, true)} style={{ padding: '6px 12px', background: '#fee2e2', color: '#991b1b', border: 'none', borderRadius: 6, cursor: 'pointer', fontSize: 12, fontWeight: 600 }}>Отклонить</button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        )}

        {/* TAB 7: USERS (RBAC) */}
        {tab === 'users' && user?.role === 'admin' && (
          <div>
            <h2 style={{ marginTop: 0, fontSize: 22 }}>Управление пользователями (RBAC)</h2>
            <div style={{ background: '#fff', padding: 20, borderRadius: 12, boxShadow: '0 1px 3px rgba(0,0,0,0.06)', overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13.5 }}>
                <thead>
                  <tr style={{ textAlign: 'left', borderBottom: '1px solid #e2e8f0', color: '#64748b', fontSize: 12 }}>
                    <th style={{ paddingBottom: 10 }}>Логин</th>
                    <th>Email</th>
                    <th>Статус</th>
                    <th>Email 2FA</th>
                    <th>Роль</th>
                    <th>Действия</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((u) => {
                    const isSelf = u.id === user?.id;
                    const sm = USER_STATUS_META[u.status] || USER_STATUS_META.active;
                    return (
                      <tr key={u.id} style={{ borderBottom: '1px solid #f1f5f9' }}>
                        <td style={{ padding: '10px 4px', fontWeight: 600 }}>
                          {u.username} {isSelf && <span style={{ fontSize: 11, color: '#0d9488' }}>(Вы)</span>}
                        </td>
                        <td>{u.email}</td>
                        <td><Badge label={sm.label} bg={sm.bg} color={sm.color} /></td>
                        <td><Badge label={u.email_2fa_enabled ? 'Включена' : 'Выкл.'} bg={u.email_2fa_enabled ? '#dcfce7' : '#f1f5f9'} color={u.email_2fa_enabled ? '#166534' : '#64748b'} /></td>
                        <td>
                          <select value={u.role} disabled={isSelf} onChange={(e) => changeRole(u, e.target.value)} style={{ padding: '5px 8px', border: '1px solid #cbd5e1', borderRadius: 6, background: isSelf ? '#f8fafc' : '#fff' }}>
                            <option value="editor">editor (Редактор)</option>
                            <option value="verifier">verifier (Верификатор)</option>
                            <option value="admin">admin (Администратор)</option>
                          </select>
                        </td>
                        <td style={{ display: 'flex', gap: 6, padding: '8px 0' }}>
                          {!isSelf && (
                            <>
                              <button type="button" onClick={() => toggleUserStatus(u)} style={{ padding: '5px 10px', border: '1px solid #cbd5e1', borderRadius: 6, background: '#fff', cursor: 'pointer', fontSize: 12 }}>
                                {u.is_active ? 'Блокировать' : 'Разблокировать'}
                              </button>
                              <button type="button" onClick={() => deleteUser(u, false)} style={{ padding: '5px 10px', border: 'none', borderRadius: 6, background: '#fee2e2', color: '#991b1b', cursor: 'pointer', fontSize: 12, fontWeight: 600 }}>
                                Удалить
                              </button>
                            </>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* TAB 8: AUDIT LOGS + PDF EXPORT */}
        {tab === 'audit' && user?.role === 'admin' && (() => {
          const q = auditSearch.trim().toLowerCase();
          const filteredAudit = !q
            ? audit
            : audit.filter((a) =>
                (a.user_email || '').toLowerCase().includes(q) ||
                (a.action || '').toLowerCase().includes(q) ||
                (a.details || '').toLowerCase().includes(q) ||
                (a.ip_address || '').toLowerCase().includes(q)
              );
          return (
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 14 }}>
                <h2 style={{ margin: 0, fontSize: 22 }}>Журнал аудита безопасности ({filteredAudit.length})</h2>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button type="button" onClick={loadAudit} disabled={auditLoading} style={{ padding: '9px 14px', background: '#0f172a', color: '#fff', border: 'none', borderRadius: 8, cursor: 'pointer', fontSize: 13, fontWeight: 600 }}>
                    {auditLoading ? 'Загрузка...' : 'Обновить'}
                  </button>
                  <button type="button" onClick={() => downloadFile('/admin/audit/export/pdf', 'audit_logs_mediaguard.pdf', 'PDF-отчёт логов')} style={{ padding: '9px 16px', background: '#dc2626', color: '#fff', border: 'none', borderRadius: 8, cursor: 'pointer', fontSize: 13, fontWeight: 700 }}>
                    Скачать PDF
                  </button>
                </div>
              </div>

              <div style={{ marginBottom: 12 }}>
                <input
                  placeholder="Поиск по пользователю, событию, деталям или IP..."
                  value={auditSearch}
                  onChange={(e) => setAuditSearch(e.target.value)}
                  style={{ width: '100%', maxWidth: 460, padding: 9, border: '1px solid #cbd5e1', borderRadius: 8, background: '#fff', boxSizing: 'border-box' }}
                />
              </div>

              {auditError && (
                <div style={{ background: '#fef2f2', border: '1px solid #fca5a5', borderLeft: '4px solid #dc2626', color: '#991b1b', padding: '10px 14px', borderRadius: 8, marginBottom: 12, fontSize: 13 }}>
                  ⚠ {auditError}
                </div>
              )}

              <div style={{ background: '#fff', padding: 20, borderRadius: 12, boxShadow: '0 1px 3px rgba(0,0,0,0.06)', overflowX: 'auto' }}>
                {auditLoading && audit.length === 0 ? (
                  <div style={{ textAlign: 'center', padding: 30, color: '#64748b' }}>Загрузка журнала событий...</div>
                ) : filteredAudit.length === 0 ? (
                  <div style={{ textAlign: 'center', padding: 30, color: '#64748b' }}>Записей в журнале аудита пока нет.</div>
                ) : (
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12.5 }}>
                    <thead>
                      <tr style={{ textAlign: 'left', borderBottom: '1px solid #e2e8f0', color: '#64748b' }}>
                        <th style={{ paddingBottom: 8 }}>Время</th>
                        <th>Пользователь</th>
                        <th>Событие</th>
                        <th>Детали</th>
                        <th>IP</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredAudit.map((a) => {
                        const ab = getAuditBadge(a.action);
                        return (
                          <tr key={a.id} style={{ borderBottom: '1px solid #f1f5f9' }}>
                            <td style={{ padding: '7px 8px 7px 0', whiteSpace: 'nowrap' }}>{new Date(a.created_at).toLocaleString()}</td>
                            <td style={{ paddingRight: 8 }}>{a.user_email || '—'}</td>
                            <td style={{ paddingRight: 8 }}><Badge label={a.action} bg={ab.bg} color={ab.color} /></td>
                            <td style={{ paddingRight: 8 }}>{a.details}</td>
                            <td><code>{a.ip_address || '—'}</code></td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          );
        })()}

        {/* TAB 9: PROFILE & EMAIL 2FA (NO QR CODE!) */}
        {tab === 'profile' && profile && (
          <div style={{ display: 'grid', gap: 18 }}>
            <h2 style={{ margin: 0, fontSize: 22 }}>Профиль и безопасность аккаунта</h2>

            {/* Email 2FA Control Card */}
            <div style={{ background: '#fff', padding: 20, borderRadius: 12, boxShadow: '0 1px 3px rgba(0,0,0,0.06)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 16 }}>
              <div style={{ maxWidth: 640 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 6 }}>
                  <strong style={{ fontSize: 16 }}>Двухфакторная аутентификация по Email (2FA)</strong>
                  <Badge label={profile.email_2fa_enabled ? 'Активна' : 'Отключена'} bg={profile.email_2fa_enabled ? '#dcfce7' : '#f1f5f9'} color={profile.email_2fa_enabled ? '#166534' : '#64748b'} />
                </div>
                <div style={{ fontSize: 13, color: '#475569', lineHeight: 1.5 }}>
                  При включённой 2FA после ввода пароля сервер отправляет одноразовый 6-значный код на ваш адрес <strong>{profile.email}</strong> (действует 10 минут). Вход без подтверждения кода невозможен.
                </div>
              </div>
              <button
                type="button"
                onClick={() => toggleEmail2FA(!profile.email_2fa_enabled)}
                style={{
                  padding: '10px 18px', borderRadius: 8, border: 'none', cursor: 'pointer', fontWeight: 700, fontSize: 13.5,
                  background: profile.email_2fa_enabled ? '#fee2e2' : '#0d9488',
                  color: profile.email_2fa_enabled ? '#991b1b' : '#ffffff',
                }}
              >
                {profile.email_2fa_enabled ? 'Отключить Email 2FA' : 'Включить Email 2FA'}
              </button>
            </div>

            {/* Password & Sessions */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: 18 }}>
              <form onSubmit={changePassword} style={{ background: '#fff', padding: 20, borderRadius: 12, display: 'grid', gap: 10, boxShadow: '0 1px 3px rgba(0,0,0,0.06)' }}>
                <strong style={{ fontSize: 15 }}>Смена пароля (срок действия: {profile.password_days_left} дн.)</strong>
                <input type="password" placeholder="Текущий пароль" value={pwForm.current_password} onChange={(e) => setPwForm({ ...pwForm, current_password: e.target.value })} style={inputStyle(false)} />
                <input type="password" placeholder="Новый пароль (от 8 симв., A-z, 0-9)" value={pwForm.new_password} onChange={(e) => setPwForm({ ...pwForm, new_password: e.target.value })} style={inputStyle(false)} />
                <button type="submit" style={{ padding: '10px 16px', background: '#0f172a', color: '#fff', border: 'none', borderRadius: 8, cursor: 'pointer', fontWeight: 600 }}>Обновить пароль</button>
              </form>

              <div style={{ background: '#fff', padding: 20, borderRadius: 12, boxShadow: '0 1px 3px rgba(0,0,0,0.06)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                  <strong style={{ fontSize: 15 }}>Активные сессии (v{profile.token_version})</strong>
                  <button type="button" onClick={revokeSessions} style={{ padding: '6px 12px', background: '#fee2e2', color: '#991b1b', border: 'none', borderRadius: 6, cursor: 'pointer', fontSize: 12, fontWeight: 600 }}>Завершить остальные</button>
                </div>
                {(profile.recent_sessions || []).map((s, idx) => (
                  <div key={idx} style={{ fontSize: 12, padding: '5px 0', borderBottom: '1px solid #f1f5f9', color: '#475569' }}>
                    <strong>{s.action}</strong> · {s.ip_address} · {new Date(s.created_at).toLocaleString()}
                  </div>
                ))}
              </div>
            </div>

            {/* External Ingest API Keys */}
            <div style={{ background: '#fff', padding: 20, borderRadius: 12, boxShadow: '0 1px 3px rgba(0,0,0,0.06)' }}>
              <strong style={{ fontSize: 15, display: 'block', marginBottom: 10 }}>API-ключи для шлюза приёма новостей (POST /api/ingest/publications)</strong>
              <form onSubmit={createApiKey} style={{ display: 'flex', gap: 10, marginBottom: 12 }}>
                <input placeholder="Название ключа (например: Редакция-бот)" value={newKeyName} onChange={(e) => setNewKeyName(e.target.value)} style={inputStyle(false)} />
                <button type="submit" style={{ padding: '9px 16px', background: '#0d9488', color: '#fff', border: 'none', borderRadius: 8, cursor: 'pointer', fontWeight: 600, whiteSpace: 'nowrap' }}>Создать ключ</button>
              </form>
              {createdApiKey && (
                <div style={{ background: '#f0fdf4', border: '1px solid #86efac', padding: 10, borderRadius: 8, marginBottom: 12, fontSize: 12.5 }}>
                  Новый X-API-Key (сохраните сейчас): <code><strong>{createdApiKey}</strong></code>
                </div>
              )}
              {(profile.api_keys || []).map((k) => (
                <div key={k.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '7px 0', borderBottom: '1px solid #f1f5f9', fontSize: 13 }}>
                  <span><strong>{k.name}</strong> · <code>{k.key_prefix}</code> {k.revoked && <Badge label="Отозван" bg="#fee2e2" color="#991b1b" />}</span>
                  {!k.revoked && (
                    <button type="button" onClick={async () => { await api(`/profile/api-keys/${k.id}`, { method: 'DELETE' }); loadData(); }} style={{ padding: '4px 10px', background: '#fee2e2', color: '#991b1b', border: 'none', borderRadius: 5, cursor: 'pointer', fontSize: 12 }}>Отозвать</button>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
