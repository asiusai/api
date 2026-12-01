import { RouteId } from './schema.ts'
export const summaryPath = (routeId: string) => `summaries/${(0xffffffff - Number.parseInt(RouteId.parse(routeId).slice(0, 8), 16)).toString(16).padStart(8, '0')}.json`
