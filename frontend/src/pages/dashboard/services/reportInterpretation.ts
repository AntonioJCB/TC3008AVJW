import type { Finding, Observation } from './clientData'

export type DnsControl = { name: 'SPF' | 'DKIM' | 'DMARC'; issues: string[]; unverified: boolean }

export function sourceCoverageAdvice(name: string, error: string): string | null {
  if (name === 'Web' && /gaierror|name or service not known|dns/i.test(error))
    return 'Revisa si el nombre debe resolver en DNS. Ese objetivo no tuvo una comprobación Web concluyente.'
  if (name === 'theHarvester' && /rate.?limit|cuota|quota/i.test(error))
    return 'Uno o más proveedores agotaron su cuota; repite la consulta cuando esté disponible, sin interpretar el vacío como ausencia de riesgos.'
  return null
}

export function missingEvaluatorExplanation(code: string): string | null {
  if (code === 'CONF-005') return 'Requiere comprobar activamente qué versiones TLS acepta el servidor.'
  if (code === 'INFRA-004') return 'Un CNAME colgante no basta: requiere confirmar que el recurso externo sea reclamable.'
  return null
}

/** Explica solo problemas DNS que el motor conservó como evidencia evaluable. */
export function dnsControlsForFinding(finding: Finding, observations: Observation[]): DnsControl[] {
  const detail = finding.evidencia?.detalle
  const raw = detail && typeof detail === 'object' && !Array.isArray(detail)
    ? (detail as Record<string, unknown>).problemas_dns : null
  const issues = Array.isArray(raw) ? raw.filter((item): item is Record<string, unknown> =>
    Boolean(item && typeof item === 'object' && !Array.isArray(item) && item.evaluable === true)) : []

  return (['SPF', 'DKIM', 'DMARC'] as const).map((name) => {
    const messages = issues.filter((item) => typeof item.code === 'string' && item.code.startsWith(name + '_'))
      .map((item) => String(item.message || item.code))
    const unverified = observations.some((item) => item.activo_id === finding.activo_id
      && item.datos.tipo_evento === 'DNS_POSTURE'
      && item.datos.check === name.toLowerCase()
      && ['unverified', 'error'].includes(String(item.datos.estado)))
    return { name, issues: messages, unverified }
  }).filter((control) => control.issues.length || control.unverified)
}
