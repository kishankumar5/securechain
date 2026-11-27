const PATHS = {
  check: ['M5 12.5l4.5 4.5L19 7.5'],
  x: ['M6 6l12 12', 'M18 6L6 18'],
  alert: ['M12 3.8L2.8 19.5h18.4z', 'M12 10v4', 'M12 16.9v.1'],
  link: [
    'M10 14a4 4 0 0 0 5.66 0l3-3a4 4 0 0 0-5.66-5.66l-1 1',
    'M14 10a4 4 0 0 0-5.66 0l-3 3a4 4 0 0 0 5.66 5.66l1-1',
  ],
  unlink: [
    'M15.5 13.5l3-2.5a4 4 0 0 0-5.66-5.66L11 7',
    'M8.5 10.5l-3 2.5a4 4 0 0 0 5.66 5.66L13 17',
    'M4 4l16 16',
  ],
  camera: ['M4 8h3l2-2.5h6L17 8h3v11H4z', 'M12 16.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z'],
  qr: [
    'M4 4h6v6H4z',
    'M14 4h6v6h-6z',
    'M4 14h6v6H4z',
    'M14 14h2.5v2.5H14z',
    'M17.5 17.5H20V20h-2.5z',
    'M14 20h1',
    'M20 14v1',
  ],
  scanner: [
    'M8 2.5h8a1 1 0 0 1 1 1v17a1 1 0 0 1-1 1H8a1 1 0 0 1-1-1v-17a1 1 0 0 1 1-1z',
    'M10 6h4v5h-4z',
    'M11 18h2',
  ],
  box: ['M3.5 7.5L12 3l8.5 4.5v9L12 21l-8.5-4.5z', 'M3.5 7.5L12 12l8.5-4.5', 'M12 12v9'],
  shield: ['M12 3l7.5 3v6c0 4.5-3.2 8-7.5 9-4.3-1-7.5-4.5-7.5-9V6z', 'M8.75 12l2.25 2.25 4.25-4.5'],
  chevron: ['M9 6l6 6-6 6'],
  back: ['M19 12H5', 'M11 6l-6 6 6 6'],
  copy: ['M8.5 8.5h11v11h-11z', 'M5.5 15.5h-1v-11h11v1'],
  printer: ['M7 9V3.5h10V9', 'M7 17H4v-7.5h16V17h-3', 'M7 14h10v6.5H7z'],
  logout: ['M9.5 4.5h-5v15h5', 'M14 8l4 4-4 4', 'M18 12H9'],
  key: ['M7.5 16a4 4 0 1 1 0-8 4 4 0 0 1 0 8z', 'M11.5 12H21', 'M18 12v3', 'M15 12v2'],
  plus: ['M12 5v14', 'M5 12h14'],
  clock: ['M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z', 'M12 7v5l3 2'],
  pin: [
    'M12 21s-6.5-6-6.5-11a6.5 6.5 0 0 1 13 0c0 5-6.5 11-6.5 11z',
    'M12 12.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z',
  ],
  refresh: ['M19.5 11a7.5 7.5 0 1 0-2.2 5.3', 'M19.5 4v7h-7'],
  search: ['M10.5 17a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13z', 'M15.5 15.5L20 20'],
  file: ['M14 3H6v18h12V7z', 'M14 3v4h4'],
  flag: ['M5 21V4', 'M5 4h11l-2 4 2 4H5'],
  external: ['M14 4h6v6', 'M20 4l-9 9', 'M18 14v6H4V6h6'],
} as const;

export type IconName = keyof typeof PATHS;

export function Icon({
  name,
  size = 18,
  className,
}: {
  name: IconName;
  size?: number;
  className?: string;
}) {
  return (
    <svg
      className={className ? `icon ${className}` : 'icon'}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      {PATHS[name].map((d) => (
        <path key={d} d={d} />
      ))}
    </svg>
  );
}
