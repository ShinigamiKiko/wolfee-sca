import { useState } from 'react'
import './_login.scss'
import AmbientBackground from '../../components/AmbientBackground'

export default function Login({ auth, mode = 'login' }) {
  return (
    <div className="login-screen">
      <AmbientBackground variant="login" />
      <div className="login-layout">
        <div className="login-brand-panel">
          <div className="login-brand">
            <img className="login-logo" src="/wolfee-logo.png" alt="Wolfee SCA" />
          </div>
          <div className="login-brand-line" />
          <div className="login-brand-caption">Security. Confidence. Assurance.</div>
        </div>
        <div className="login-card">
          {mode === 'change'
            ? <ChangePasswordForm auth={auth} />
            : <LoginForm auth={auth} />}
        </div>
      </div>
    </div>
  )
}

function LoginForm({ auth }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [remember, setRemember] = useState(false)
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async e => {
    e.preventDefault()
    if (!username.trim() || !password) return
    setBusy(true)
    setErr('')
    try {
      await auth.login(username.trim(), password, remember)
    } catch (ex) {
      setErr(ex.message === 'invalid credentials' ? 'Invalid username or password' : ex.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit}>
      <div className="login-title">Sign in</div>
      <div className="login-note">Welcome back! Please sign in to continue</div>
      <label className="modal-label" htmlFor="login-username">Username</label>
      <div className="login-field">
        <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8" r="3.5"/><path d="M4.5 20c.7-3.4 3.2-5.2 7.5-5.2s6.8 1.8 7.5 5.2"/></svg>
        <input
          id="login-username"
          className="modal-input"
          value={username}
          onChange={e => setUsername(e.target.value)}
          autoComplete="username"
          autoFocus
        />
      </div>
      <label className="modal-label" htmlFor="login-password">Password</label>
      <div className="login-field">
        <svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5.5" y="10" width="13" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3"/></svg>
        <input
          id="login-password"
          className="modal-input"
          type="password"
          value={password}
          onChange={e => setPassword(e.target.value)}
          autoComplete="current-password"
        />
      </div>
      <label className="login-remember">
        <input type="checkbox" checked={remember} onChange={e => setRemember(e.target.checked)} />
        <span className="login-check" aria-hidden="true" />
        <span>Remember me</span>
      </label>
      {err && <div className="login-err">{err}</div>}
      <button className="btn btn-accent login-submit" disabled={busy || !username.trim() || !password}>
        {busy ? 'Signing in…' : 'Sign in →'}
      </button>
    </form>
  )
}

function ChangePasswordForm({ auth }) {
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async e => {
    e.preventDefault()
    if (next !== confirm) { setErr('Passwords do not match'); return }
    if (next.length < 8) { setErr('New password must be at least 8 characters'); return }
    setBusy(true)
    setErr('')
    try {
      await auth.changePassword(current, next)
    } catch (ex) {
      setErr(ex.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit}>
      <div className="login-title">Change your password</div>
      <div className="login-note">
        Your account uses a temporary password. Set a new one to continue.
      </div>
      <label className="modal-label">Current password</label>
      <input className="modal-input" type="password" value={current}
        onChange={e => setCurrent(e.target.value)} autoComplete="current-password" autoFocus />
      <label className="modal-label">New password</label>
      <input className="modal-input" type="password" value={next}
        onChange={e => setNext(e.target.value)} autoComplete="new-password" />
      <label className="modal-label">Repeat new password</label>
      <input className="modal-input" type="password" value={confirm}
        onChange={e => setConfirm(e.target.value)} autoComplete="new-password" />
      {err && <div className="login-err">{err}</div>}
      <div className="login-acts">
        <button type="button" className="btn btn-outline" onClick={auth.logout}>Sign out</button>
        <button className="btn btn-accent" disabled={busy || !current || !next || !confirm}>
          {busy ? 'Saving…' : 'Set password →'}
        </button>
      </div>
    </form>
  )
}
