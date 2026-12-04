import { useEffect, useRef, useState } from 'react'
import type { FormEvent, KeyboardEvent } from 'react'
import Markdown from 'react-markdown'
import { RotateCcw, Send, Sparkles, Trash2, User } from 'lucide-react'
import { MAX_MESSAGE_LENGTH, sendAssistantMessage, type ChatMessage } from '../../../services/assistantApi'
import './assistantChat.css'

const SUGGESTIONS = [
  'Explícame mi resultado en palabras simples',
  '¿Qué debería corregir primero?',
  '¿Mi riesgo de fuga de datos es cero?',
  '¿Por qué mi puntaje es parcial?',
]
const MAX_HISTORY = 12

export default function AssistantChat() {
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [input, setInput] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [domain, setDomain] = useState<string | null>(null)
  const listRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const list = listRef.current
    if (list) list.scrollTop = list.scrollHeight
  }, [messages, loading])

  async function ask(history: ChatMessage[]) {
    setLoading(true)
    setError(null)
    try {
      const reply = await sendAssistantMessage(history.slice(-MAX_HISTORY))
      setMessages([...history, { role: 'assistant', content: reply.respuesta }])
      setDomain(reply.dominio)
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'No se pudo obtener respuesta del asistente.')
    } finally {
      setLoading(false)
    }
  }

  function send(text: string) {
    const content = text.trim()
    if (!content || loading) return
    const history: ChatMessage[] = [...messages, { role: 'user', content }]
    setMessages(history)
    setInput('')
    void ask(history)
  }

  function handleSubmit(event: FormEvent) {
    event.preventDefault()
    send(input)
  }

  function handleKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault()
      send(input)
    }
  }

  function clearConversation() {
    setMessages([])
    setError(null)
    setInput('')
  }

  const canRetry = error !== null && messages[messages.length - 1]?.role === 'user'

  return (
    <div className="assistant-chat">
      <p className="assistant-chat-note">
        Las respuestas las genera una IA a partir de los resultados de tu último escaneo terminado
        {domain ? ` (${domain})` : ''} y pueden contener errores. El puntaje de riesgo lo calcula el motor de la plataforma, no la IA.
      </p>

      <div className="assistant-chat-list" ref={listRef} role="log" aria-live="polite" aria-busy={loading}>
        {messages.length === 0 && !loading ? (
          <div className="assistant-chat-empty">
            <Sparkles size={22} aria-hidden="true" />
            <p>Pregúntame sobre tus escaneos, tus hallazgos o tu nivel de riesgo.</p>
            <div className="assistant-chat-suggestions">
              {SUGGESTIONS.map((suggestion) => (
                <button key={suggestion} type="button" onClick={() => send(suggestion)}>{suggestion}</button>
              ))}
            </div>
          </div>
        ) : null}

        {messages.map((message, index) => (
          <div key={index} className={`chat-turn ${message.role}`}>
            <span className="chat-avatar" aria-hidden="true">
              {message.role === 'user' ? <User size={16} /> : <Sparkles size={16} />}
            </span>
            <div className="chat-bubble">
              <span className="chat-sr-label">{message.role === 'user' ? 'Tú: ' : 'Asistente: '}</span>
              {message.role === 'user' ? (
                <p>{message.content}</p>
              ) : (
                <Markdown skipHtml disallowedElements={['img']} components={{ a: ({ children }) => <>{children}</> }}>
                  {message.content}
                </Markdown>
              )}
            </div>
          </div>
        ))}

        {loading ? (
          <div className="chat-turn assistant">
            <span className="chat-avatar" aria-hidden="true"><Sparkles size={16} /></span>
            <div className="chat-bubble chat-thinking">Analizando tus resultados…</div>
          </div>
        ) : null}
      </div>

      {error ? (
        <div className="assistant-chat-error" role="alert">
          <span>{error}</span>
          {canRetry ? (
            <button type="button" onClick={() => void ask(messages)} disabled={loading}>
              <RotateCcw size={14} aria-hidden="true" /> Reintentar
            </button>
          ) : null}
        </div>
      ) : null}

      <form className="assistant-chat-form" onSubmit={handleSubmit}>
        <label htmlFor="assistant-input" className="chat-sr-label">Escribe tu pregunta</label>
        <textarea
          id="assistant-input"
          rows={2}
          maxLength={MAX_MESSAGE_LENGTH}
          placeholder="Escribe tu pregunta… (Enter envía, Shift+Enter nueva línea)"
          value={input}
          onChange={(event) => setInput(event.target.value)}
          onKeyDown={handleKeyDown}
        />
        <button type="submit" className="assistant-chat-send" disabled={loading || !input.trim()}>
          <Send size={16} aria-hidden="true" /> Enviar
        </button>
      </form>

      <div className="assistant-chat-tools">
        <span>{input.length > MAX_MESSAGE_LENGTH * 0.75 ? `${input.length}/${MAX_MESSAGE_LENGTH}` : ''}</span>
        <button type="button" className="assistant-chat-clear" onClick={clearConversation} disabled={loading || messages.length === 0}>
          <Trash2 size={14} aria-hidden="true" /> Nueva conversación
        </button>
      </div>
    </div>
  )
}