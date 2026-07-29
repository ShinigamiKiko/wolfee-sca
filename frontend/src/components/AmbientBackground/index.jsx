export default function AmbientBackground({ variant = 'app' }) {
  return (
    <div className={`ambient-bg ambient-bg--${variant}`} aria-hidden="true">
      <img className="ambient-bg__circuit" src="/ambient-circuit.svg" alt="" />
      <div className="ambient-bg__glow ambient-bg__glow--one" />
      <div className="ambient-bg__glow ambient-bg__glow--two" />
      <div className="ambient-bg__ring ambient-bg__ring--one" />
      <div className="ambient-bg__ring ambient-bg__ring--two" />
      <div className="ambient-bg__ring ambient-bg__ring--three" />
      <div className="ambient-bg__beam ambient-bg__beam--one" />
      <div className="ambient-bg__beam ambient-bg__beam--two" />
      <span className="ambient-bg__node ambient-bg__node--one" />
      <span className="ambient-bg__node ambient-bg__node--two" />
      <span className="ambient-bg__node ambient-bg__node--three" />
      <span className="ambient-bg__node ambient-bg__node--four" />
    </div>
  )
}
