import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import { MessageSquare, Square } from 'lucide-react'
import { Composer } from '../components/chat/Composer'
import { ModelOptions } from '../components/chat/ModelOptions'
import { ConversationList, RunningDot } from '../components/chat/ConversationList'
import { UsageBar } from '../components/chat/UsageBar'
import { HealthBar } from '../components/chat/HealthBar'
import { Transcript } from '../components/chat/Transcript'
import { WrapupGateDialog, useWrapupGate } from '../components/chat/WrapupPrompt'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { SelectRoot, SelectTrigger, SelectContent, SelectItem, SelectValue } from '../components/ui/select'
import { useChatComposer } from '../hooks/useChatComposer'
import { useConversations } from '../hooks/useConversations'
import { useConversationStream } from '../hooks/useConversationStream'
import { FALLBACK_MODELS, getLLMSettings, getLLMStatus, llmSettingsKey, llmStatusKey } from '../lib/api/llm'
import { HOST_ACCOUNT, accountLabel, claudeAccountsKey, getClaudeAccounts } from '../lib/api/accounts'
import type { ChatEvent } from '../lib/chat-types'

const PANE = 'rounded-xl bg-card ring-1 ring-foreground/10'
const PILL_TRIGGER =
  "gap-1.5 rounded-full border-border/60 bg-muted/30 pr-2 pl-3 text-sm text-muted-foreground hover:bg-muted/60 hover:text-foreground data-[size=sm]:h-8 data-[size=sm]:rounded-full dark:bg-muted/30 dark:hover:bg-muted/60 [&_svg:not([class*='size-'])]:size-3.5"

function lastUsage(events: ChatEvent[]) {
  for (let i = events.length - 1; i >= 0; i--) {
    if (events[i].kind === 'result' && events[i].usage) return events[i].usage!
  }
  return null
}

export default function Chat() {
  const [params, setParams] = useSearchParams()
  const activeId = params.get('c')
  const [newModel, setNewModel] = useState('sonnet')
  const { data: llmStatus } = useQuery({ queryKey: llmStatusKey, queryFn: getLLMStatus })
  const models = llmStatus?.models ?? FALLBACK_MODELS
  const { data: llmSettings } = useQuery({ queryKey: llmSettingsKey, queryFn: getLLMSettings })
  const { data: accountsData } = useQuery({ queryKey: claudeAccountsKey, queryFn: getClaudeAccounts })
  const accounts = accountsData?.accounts ?? []
  // Until the operator picks one, new conversations take the server's default account.
  const [pickedAccount, setPickedAccount] = useState<string | null>(null)
  const newAccount = pickedAccount ?? (llmSettings?.default_account || HOST_ACCOUNT)
  const { conversations, create, rename, remove } = useConversations()
  const conversation = conversations.find(c => c.id === activeId) ?? null
  const stream = useConversationStream(conversation?.id ?? null)
  const composer = useChatComposer(conversation?.id ?? null)
  const pendingWrapup = useWrapupGate()
  const [gateOpen, setGateOpen] = useState(false)

  const status = stream.status ?? conversation?.status ?? null
  const usage = useMemo(() => lastUsage(stream.events), [stream.events])

  function select(id: string | null) {
    const next = new URLSearchParams(params)
    if (id) next.set('c', id)
    else next.delete('c')
    setParams(next)
  }

  function createAndSelect(model: string) {
    create.mutate({ model, account_id: pickedAccount ?? undefined }, { onSuccess: c => select(c.id) })
  }

  function handleDelete(ids: string[]) {
    remove.mutate(ids, { onSuccess: () => activeId && ids.includes(activeId) && select(null) })
  }

  return (
    <div className="grid h-[calc(100svh-3rem)] grid-rows-[minmax(0,14rem)_minmax(0,1fr)] gap-3 p-3 lg:grid-cols-[18rem_1fr] lg:grid-rows-1">
      <ConversationList
        conversations={conversations}
        activeId={activeId}
        onSelect={select}
        onNew={() => createAndSelect(newModel)}
        onRename={(id, title) => rename.mutate({ id, title })}
        onDelete={handleDelete}
        creating={create.isPending}
      />

      {conversation ? (
        <div className={`${PANE} flex min-h-0 min-w-0 flex-col`}>
          <div className="flex items-center gap-2 border-b border-border px-3 py-2">
            <Badge className="px-1.5 py-0 text-xs">{conversation.model}</Badge>
            {(conversation.account_id || accounts.length > 0) && (
              <Badge variant="outline" className="px-1.5 py-0 text-xs" title="Claude account">
                {accountLabel(accounts, conversation.account_id)}
              </Badge>
            )}
            <h2 className="min-w-0 flex-1 truncate text-sm font-medium">{conversation.title}</h2>
            <UsageBar usage={usage} />
            <HealthBar status={status} health={conversation.health} />
            {status === 'running' && (
              <>
                <span className="flex items-center gap-1.5 text-xs text-sky-600 dark:text-sky-400">
                  <RunningDot />
                  Live
                </span>
                <Button size="xs" variant="destructive" onClick={() => composer.stop.mutate()} aria-label="Stop">
                  <Square className="fill-current" />
                  Stop
                </Button>
              </>
            )}
          </div>
          {stream.error && <div className="px-3 py-1 text-xs text-muted-foreground">{stream.error}</div>}
          <Transcript key={conversation.id} events={stream.events} status={status} />
          <Composer
            text={composer.text}
            onTextChange={composer.setText}
            onSubmit={() => (pendingWrapup && composer.text.trim() ? setGateOpen(true) : composer.submit())}
            onStop={() => composer.stop.mutate()}
            models={models}
            model={conversation.model ?? 'sonnet'}
            onModelChange={m => composer.setModel.mutate(m)}
            {...(accounts.length > 0 && !conversation.session_id && status !== 'running'
              ? {
                  accounts: [{ id: HOST_ACCOUNT, label: 'Host login' }, ...accounts],
                  account: conversation.account_id || HOST_ACCOUNT,
                  onAccountChange: (a: string) => composer.setAccount.mutate(a === HOST_ACCOUNT ? '' : a),
                }
              : {})}
            status={status}
            sending={composer.send.isPending}
          />
          <WrapupGateDialog open={gateOpen} onOpenChange={setGateOpen} onSend={composer.submit} />
        </div>
      ) : (
        <div className={`${PANE} flex min-h-0 min-w-0 flex-col items-center justify-center gap-3 p-6 text-center`}>
          <div className="flex size-12 items-center justify-center rounded-full bg-primary/10 text-primary">
            <MessageSquare className="size-6" />
          </div>
          <h2 className="text-base font-medium">Start a new conversation</h2>
          <p className="max-w-sm text-xs text-muted-foreground">
            Pick a model{accounts.length > 0 ? ' and a Claude account' : ''} and begin, or select an existing conversation from the list.
          </p>
          <div className="flex flex-wrap items-center justify-center gap-2">
            <SelectRoot value={newModel} onValueChange={setNewModel}>
              <SelectTrigger size="sm" aria-label="Model" className={PILL_TRIGGER}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <ModelOptions models={models} />
              </SelectContent>
            </SelectRoot>
            {accounts.length > 0 && (
              <SelectRoot value={newAccount} onValueChange={setPickedAccount}>
                <SelectTrigger size="sm" aria-label="Claude account" className={PILL_TRIGGER}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={HOST_ACCOUNT}>Host login</SelectItem>
                  {accounts.map(a => (
                    <SelectItem key={a.id} value={a.id}>
                      {a.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </SelectRoot>
            )}
            <Button size="sm" onClick={() => createAndSelect(newModel)} disabled={create.isPending}>
              New conversation
            </Button>
          </div>
        </div>
      )}
    </div>
  )
}
