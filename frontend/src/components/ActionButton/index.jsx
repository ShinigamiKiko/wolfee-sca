export default function ActionButton({
  permission,
  can,
  loading = false,
  disabled = false,
  disabledReason,
  children,
  ...props
}) {
  const allowed = !permission || !can || can(permission)
  const isDisabled = disabled || loading || !allowed
  const title = isDisabled && (disabledReason || (!allowed ? `Requires ${permission}` : undefined))

  return (
    <button
      type="button"
      {...props}
      disabled={isDisabled}
      title={title || props.title}
      aria-disabled={isDisabled}
      aria-busy={loading || undefined}
    >
      {loading ? 'Working…' : children}
    </button>
  )
}
