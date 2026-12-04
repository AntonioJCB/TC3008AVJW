import { supabase } from '../../../services/supabase'

export type ChatMessage = { role: 'user' | 'assistant'; content: string }
export type ChatReply = { respuesta: string; escaneo_id: string | null; dominio: string | null }

export const MAX_MESSAGE_LENGTH = 2000

export class AssistantRequestError extends Error {}

export async function sendAssistantMessage(messages: ChatMessage[], scanId?: string): Promise<ChatReply> {
  if (!supabase) throw new AssistantRequestError('Supabase no está configurado.')
  const { data: { session } } = await supabase.auth.getSession()
  if (!session) throw new AssistantRequestError('Tu sesión terminó. Vuelve a iniciar sesión.')

  const baseUrl = import.meta.env.VITE_API_URL?.trim().replace(/\/$/, '') || 'http://localhost:8000'
  let response: Response
  try {
    response = await fetch(`${baseUrl}/api/asistente/chat`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${session.access_token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ mensajes: messages, ...(scanId ? { escaneo_id: scanId } : {}) }),
    })
  } catch {
    throw new AssistantRequestError('No se pudo conectar con el backend. Comprueba que esté iniciado.')
  }

  const result = await response.json().catch(() => null) as (Partial<ChatReply> & { detail?: unknown }) | null
  if (!response.ok) {
    throw new AssistantRequestError(
      typeof result?.detail === 'string' ? result.detail : 'El asistente no pudo responder. Inténtalo de nuevo.',
    )
  }
  if (!result || typeof result.respuesta !== 'string') {
    throw new AssistantRequestError('El backend devolvió una respuesta vacía.')
  }
  return { respuesta: result.respuesta, escaneo_id: result.escaneo_id ?? null, dominio: result.dominio ?? null }
}