import { useValue } from '@legendapp/state/react'
import { useMemo } from 'react'
import { useActiveTheme } from '../../lib/useThemeChoice'
import { builtinTheme, defaultThemeId } from '../../lib/themes'
import { settings$ } from '../../states/settings'
import {
  bubbleThemeFromTokens,
  readerThemeFromTokens,
  surfaceColor,
  type BubbleTheme,
  type FrameSurface,
  type ReaderTheme,
} from './frameTheme'

/** The palette a reader body frame should paint with. */
export function useReaderTheme(): ReaderTheme {
  const def = useActiveTheme()
  const darkenStyled = useValue(settings$.darkMessageBodies)
  return useMemo(() => readerThemeFromTokens(def.appearance, def.tokens, darkenStyled), [def, darkenStyled])
}

function useMessageBodyThemeSelection() {
  const activeTheme = useActiveTheme()
  const darkenStyled = useValue(settings$.darkMessageBodies)
  const pinned = useValue(() => settings$.conversationToolbar.get().includes('messageBodyAppearance'))
  const chosen = useValue(settings$.messageBodyAppearance)
  const appearance = chosen ?? (darkenStyled ? activeTheme.appearance : 'light')
  const bodyTheme = !pinned
    ? null
    : appearance === activeTheme.appearance
      ? activeTheme
      : builtinTheme(defaultThemeId(appearance))!
  return { activeTheme, bodyTheme, darkenStyled }
}

/** The conversation body palette when the toolbar control is enabled. */
export function useMessageBodyTheme() {
  return useMessageBodyThemeSelection().bodyTheme
}

/** The palette a bubble body frame should paint with, for the bubble or row it sits in. */
export function useBubbleTheme(outgoing: boolean, surface: FrameSurface = 'bubble'): BubbleTheme {
  const { activeTheme, bodyTheme, darkenStyled } = useMessageBodyThemeSelection()
  const def = bodyTheme ?? activeTheme
  const invertLightCanvas = bodyTheme ? def.appearance === 'dark' : darkenStyled
  const lightenStyled = bodyTheme?.appearance === 'light'
  return useMemo(() => {
    const theme = bubbleThemeFromTokens(def.appearance, def.tokens, outgoing, invertLightCanvas, surface)
    return lightenStyled
      ? { ...theme, lightenStyled, darkenedBackdrop: surfaceColor(def.tokens, outgoing, surface) }
      : theme
  }, [def, outgoing, invertLightCanvas, lightenStyled, surface])
}
