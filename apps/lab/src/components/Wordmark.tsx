/** The AuthScope lockup: a viewfinder mark with the lab's cut corner, and the name in wide capitals. */
export function Mark({ size = 22, dark = false }: { size?: number; dark?: boolean }) {
  return (
    <svg aria-hidden="true" width={size} height={size} viewBox="0 0 24 24" className="mark">
      <polygon points="2,2 22,2 22,16 16,22 2,22" fill="none" stroke={dark ? "#F2F2F2" : "#2443B8"} strokeWidth={2.6} />
      <rect x={8.5} y={8.5} width={7} height={7} fill={dark ? "#FF5C55" : "#2443B8"} />
    </svg>
  );
}

export function Wordmark({ size = 20, dark = false }: { size?: number; dark?: boolean }) {
  return (
    <span className="wordmark" style={{ fontSize: size }}>
      <Mark size={Math.round(size * 1.1)} dark={dark} />
      <span>AuthScope</span>
    </span>
  );
}
