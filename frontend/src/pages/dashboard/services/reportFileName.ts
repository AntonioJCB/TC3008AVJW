import type { Scan } from './clientData'

/** Nombre compartido por los archivos del análisis seleccionado. */
export function reportFileName(domain: string, scan: Scan, extension: 'pdf' | 'xlsx'): string {
  const safeDomain = domain.trim().toLowerCase().replace(/[^a-z0-9.-]+/g, '_') || 'organizacion'
  const timestamp = scan.finalizado_en ?? scan.iniciado_en
  const date = timestamp ? new Date(timestamp).toISOString().slice(0, 10) : 'sin_fecha'
  return `BaxterSec_analisis_${safeDomain}_${date}_${scan.id.slice(0, 8)}.${extension}`
}
