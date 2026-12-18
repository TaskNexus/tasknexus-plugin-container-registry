import { Outlet } from 'react-router'

export function RegistryConsoleLayout() {
  return (
    <div className="flex min-h-full flex-col">
      <Outlet />
    </div>
  )
}
