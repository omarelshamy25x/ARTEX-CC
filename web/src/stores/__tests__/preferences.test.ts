import { afterEach, describe, expect, it } from 'vitest'
import { applyTypography } from '../preferences'

describe('applyTypography', () => {
  afterEach(() => applyTypography('atkinson', '100'))

  it('switches the UI font with a data attribute on html', () => {
    applyTypography('geist', '100')
    expect(document.documentElement.dataset.font).toBe('geist')
    applyTypography('atkinson', '100')
    expect(document.documentElement.dataset.font).toBeUndefined()
  })

  it('scales the root font size and clears it at 100%', () => {
    applyTypography('atkinson', '125')
    expect(document.documentElement.style.fontSize).toBe('125%')
    applyTypography('atkinson', '100')
    expect(document.documentElement.style.fontSize).toBe('')
  })
})
