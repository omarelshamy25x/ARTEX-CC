import { describe, it, expect, vi, afterEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Link, MemoryRouter, Route, Routes, useLocation } from 'react-router-dom'
import { ErrorBoundary } from '../ErrorBoundary'

function Broken(): never {
  throw new Error('dashboard exploded')
}

function Layout() {
  const { pathname } = useLocation()
  return (
    <>
      <Link to="/">Dashboard</Link>
      <Link to="/findings">Findings</Link>
      <ErrorBoundary resetKey={pathname}>
        <Routes>
          <Route path="/" element={<Broken />} />
          <Route path="/findings" element={<p>findings page</p>} />
        </Routes>
      </ErrorBoundary>
    </>
  )
}

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Layout />
    </MemoryRouter>,
  )
}

afterEach(() => {
  vi.restoreAllMocks()
})

describe('ErrorBoundary', () => {
  it('clears a page crash when navigating to another route', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    renderAt('/')
    expect(screen.getByText('Something went wrong')).toBeInTheDocument()
    expect(screen.getByText('dashboard exploded')).toBeInTheDocument()

    await userEvent.click(screen.getByRole('link', { name: 'Findings' }))

    expect(await screen.findByText('findings page')).toBeInTheDocument()
    expect(screen.queryByText('Something went wrong')).not.toBeInTheDocument()
  })

  it('shows the error for a page that crashes after navigating to it', async () => {
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    renderAt('/findings')
    expect(screen.getByText('findings page')).toBeInTheDocument()

    await userEvent.click(screen.getByRole('link', { name: 'Dashboard' }))

    expect(await screen.findByText('dashboard exploded')).toBeInTheDocument()
    expect(consoleError.mock.calls.filter(([msg]) => msg === 'ErrorBoundary caught:')).toHaveLength(1)
  })
})
