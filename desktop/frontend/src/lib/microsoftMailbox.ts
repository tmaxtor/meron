import type { Account } from '../types'

const MICROSOFT_CONSUMER_DOMAIN = /^(outlook|hotmail|live)\.[a-z.]+$|^msn\.com$/

/** Microsoft 365 (including custom enterprise domains) or personal Outlook/Hotmail/Live mail. */
export function isMicrosoftMailbox(account: Account) {
  const domain = account.email.trim().toLowerCase().split('@').at(-1) ?? ''
  const host = account.imap_host.trim().toLowerCase().replace(/\.$/, '')
  return (
    account.auth_type === 'outlook_oauth' ||
    account.provider === 'outlook' ||
    host === 'outlook.office365.com' ||
    host === 'imap-mail.outlook.com' ||
    host.endsWith('.office365.com') ||
    MICROSOFT_CONSUMER_DOMAIN.test(domain)
  )
}
