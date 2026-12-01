// The simulated route: checkpoints in order, with real coordinates, and the
// demo-scale minimum transit times configured between them.

export interface Stop {
  name: string;
  location: string;
  lat: number;
  lon: number;
}

export const STOPS: readonly Stop[] = [
  { name: 'Factory outbound', location: 'Shenzhen, CN', lat: 22.543096, lon: 114.057865 },
  { name: 'Export port', location: 'Port of Yantian, CN', lat: 22.579932, lon: 114.270117 },
  { name: 'Import port', location: 'Port of Long Beach, US', lat: 33.754185, lon: -118.216458 },
  { name: 'Regional DC', location: 'Reno, NV, US', lat: 39.529633, lon: -119.813803 },
  { name: 'Cross-dock', location: 'Denver, CO, US', lat: 39.739236, lon: -104.990251 },
  { name: 'Hub', location: 'Chicago, IL, US', lat: 41.878113, lon: -87.629799 },
  { name: 'Store receiving', location: 'Boston, MA, US', lat: 42.360081, lon: -71.058884 },
];

export interface PlannedCheckpoint {
  name: string;
  location: string;
  sequence_order: number;
  lat_e6: number | null;
  lon_e6: number | null;
}

/**
 * n checkpoints spread along the route from factory to store. Past the named
 * stops, extra checkpoints are generic and have no coordinates.
 */
export function planRoute(n: number, run: string): PlannedCheckpoint[] {
  if (!Number.isSafeInteger(n) || n < 1)
    throw new RangeError('A route needs at least one checkpoint.');
  return Array.from({ length: n }, (_, i) => {
    const stop =
      n <= STOPS.length
        ? STOPS[n === 1 ? 0 : Math.round((i * (STOPS.length - 1)) / (n - 1))]
        : STOPS[i];
    return stop
      ? {
          name: `${stop.name} scanner (sim ${run})`,
          location: stop.location,
          sequence_order: i + 1,
          lat_e6: Math.round(stop.lat * 1e6),
          lon_e6: Math.round(stop.lon * 1e6),
        }
      : {
          name: `Checkpoint ${i + 1} scanner (sim ${run})`,
          location: `Simulated site ${i + 1}`,
          sequence_order: i + 1,
          lat_e6: null,
          lon_e6: null,
        };
  });
}

export interface TransitTime {
  from_device_id: string;
  to_device_id: string;
  min_transit_seconds: number;
}

/**
 * Time-compressed minimum transit times for every forward pair: legSeconds per
 * route step. Real distances would need hours per leg; configured values
 * override the distance default (docs/API.md).
 */
export function transitTimes(deviceIds: readonly string[], legSeconds: number): TransitTime[] {
  const rows: TransitTime[] = [];
  for (let i = 0; i < deviceIds.length; i++) {
    for (let j = i + 1; j < deviceIds.length; j++) {
      rows.push({
        from_device_id: deviceIds[i]!,
        to_device_id: deviceIds[j]!,
        min_transit_seconds: legSeconds * (j - i),
      });
    }
  }
  return rows;
}
