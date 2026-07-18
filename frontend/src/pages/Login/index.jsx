import { useState } from 'react'
import './_login.scss'

export default function Login({ auth, mode = 'login' }) {
  return (
    <div className="login-screen">
      <div className="login-card">
        <div className="login-brand">
          <img className="login-logo" src="/logo.png?v=2" alt="Wolfee SCA" />
        </div>
        {mode === 'change'
          ? <ChangePasswordForm auth={auth} />
          : <LoginForm auth={auth} />}
      </div>
    </div>
  )
}

function LoginForm({ auth }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async e => {
    e.preventDefault()
    if (!username.trim() || !password) return
    setBusy(true)
    setErr('')
    try {
      await auth.login(username.trim(), password)
    } catch (ex) {
      setErr(ex.message === 'invalid credentials' ? 'Invalid username or password' : ex.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit}>
      <div className="login-title">Sign in</div>
      <label className="modal-label">Username</label>
      <input
        className="modal-input"
        value={username}
        onChange={e => setUsername(e.target.value)}
        autoComplete="username"
        autoFocus
      />
      <label className="modal-label">Password</label>
      <input
        className="modal-input"
        type="password"
        value={password}
        onChange={e => setPassword(e.target.value)}
        autoComplete="current-password"
      />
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
