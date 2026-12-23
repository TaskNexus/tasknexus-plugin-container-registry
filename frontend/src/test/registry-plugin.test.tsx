import '@testing-library/jest-dom/vitest'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import i18next from 'i18next'
import { I18nextProvider, initReactI18next } from 'react-i18next'
import { MemoryRouter } from 'react-router'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { confirm, http } from '@tasknexus/plugin-sdk'
import { RegistryProjectSettingsPanel } from '@/features/settings/registry-project-settings'
import { RegistrySettingsPanel } from '@/features/settings/registry-settings-panel'
import containerRegistryPlugin from '@/index'
import { registryLocale, registrySettingsLocale } from '@/locales'
import {
  formatBytes,
  providerDisplayLabel,
  registryApi,
  type RegistryInstanceItem,
  type RegistryProjectBindingItem,
} from '@/service/registry-api'

function createTestI18n() {
  const instance = i18next.createInstance()
  void instance.use(initReactI18next).init({
    lng: 'zh',
    fallbackLng: 'zh',
    resources: {
      zh: {
        container_registry: registryLocale.zh,
        containerRegistrySettings: registrySettingsLocale.zh,
      },
      en: {
        container_registry: registryLocale.en,
        containerRegistrySettings: registrySettingsLocale.en,
      },
    },
    interpolation: { escapeValue: false },
  })
  return instance
}

function renderWithProviders(element: React.ReactElement) {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
    },
  })
  return render(
    <I18nextProvider i18n={createTestI18n()}>
      <QueryClientProvider client={queryClient}>
        <MemoryRouter>{element}</MemoryRouter>
      </QueryClientProvider>
    </I18nextProvider>,
  )
}

const sampleInstances: RegistryInstanceItem[] = [
  {
    id: 1,
    name: '阿里云杭州个人版',
    slug: 'aliyun-hz',
    provider: 'aliyun_acr_personal',
    region_id: 'cn-hangzhou',
    instance_id: '',
    endpoint: 'registry.cn-hangzhou.aliyuncs.com',
    vpc_endpoint: 'registry-vpc.cn-hangzhou.aliyuncs.com',
    default_namespace: 'gem_private',
    registry_username: 'gem',
    has_access_key: true,
    has_registry_password: true,
    verify_ssl: true,
    is_default: true,
    enabled: true,
    description: '',
    last_latency_ms: 88,
    last_checked_at: '2026-01-01T00:00:00Z',
    last_status_message: '连接成功',
    project_binding_count: 1,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  },
  {
    id: 2,
    name: '企业版异常实例',
    slug: 'aliyun-ee-broken',
    provider: 'aliyun_acr_enterprise',
    region_id: 'cn-shanghai',
    instance_id: 'cri-123456',
    endpoint: 'ee.registry.example.com',
    vpc_endpoint: '',
    default_namespace: 'ops',
    registry_username: '',
    has_access_key: true,
    has_registry_password: false,
    verify_ssl: true,
    is_default: false,
    enabled: true,
    description: '',
    last_latency_ms: 420,
    last_checked_at: '2026-01-01T00:00:00Z',
    last_status_message: '认证失败：AccessKey 无效',
    project_binding_count: 0,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  },
]

const sampleBindings: RegistryProjectBindingItem[] = [
  {
    id: 31,
    project: 3,
    project_name: '战斗服项目',
    instance: 1,
    instance_name: '阿里云杭州个人版',
    instance_slug: 'aliyun-hz',
    instance_provider: 'aliyun_acr_personal',
    allowed_namespaces: ['gem_private', 'game-*'],
    default_namespace: 'gem_private',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  },
]

describe('container_registry plugin contract', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
    vi.mocked(confirm).mockResolvedValue(true)
  })

  it('registers routes, navigation, settings, permissions, and param controls', () => {
    expect(containerRegistryPlugin.id).toBe('container_registry')
    expect(containerRegistryPlugin.routes?.[0]?.path).toBe('container-registry')
    expect(containerRegistryPlugin.navigation?.[0]?.items?.[0]?.to).toBe('/container-registry')
    expect(containerRegistryPlugin.settings?.general).toHaveLength(1)
    expect(containerRegistryPlugin.settings?.project).toHaveLength(1)
    expect(containerRegistryPlugin.permissionGroups?.[0]?.permissions.map((item) => item.key)).toEqual([
      'container_registry.view',
      'container_registry.pull_token',
      'container_registry.operate',
      'container_registry.delete',
      'container_registry.manage',
    ])
    expect(containerRegistryPlugin.paramControls?.map((item) => item.type)).toEqual(['registry_image_tag'])
  })

  it('formats byte sizes and provider labels accurately', () => {
    expect(formatBytes(0)).toBe('0 B')
    expect(formatBytes(512)).toBe('512 B')
    expect(formatBytes(1024 * 1024 * 184)).toBe('184 MB')
    expect(providerDisplayLabel('aliyun_acr_personal')).toContain('个人版')
    expect(providerDisplayLabel('aliyun_acr_enterprise')).toContain('企业版')
    expect(providerDisplayLabel('oci_v2')).toContain('OCI')
  })

  it('prefixes all REST calls with /api/container-registry', async () => {
    const getSpy = vi.spyOn(http, 'get').mockResolvedValue({ data: [] } as never)
    await registryApi.listInstances(3)
    expect(getSpy).toHaveBeenCalledWith('/api/container-registry/instances/', {
      params: { project_id: 3 },
    })
    getSpy.mockRestore()
  })

  it('renders tabbed registry settings, accurate status dots, delete confirm, and form validation', async () => {
    vi.spyOn(registryApi, 'listInstances').mockResolvedValue(sampleInstances)
    vi.spyOn(registryApi, 'listBindings').mockResolvedValue(sampleBindings)
    const deleteInstanceSpy = vi.spyOn(registryApi, 'deleteInstance').mockResolvedValue(undefined)

    renderWithProviders(<RegistrySettingsPanel onDirtyChange={() => {}} />)

    await screen.findByText('阿里云杭州个人版')

    const statusDots = screen.getAllByTestId('status-dot')
    expect(statusDots[0]).toHaveAttribute('data-tone', 'success')
    expect(statusDots[1]).toHaveAttribute('data-tone', 'error')

    vi.mocked(confirm).mockResolvedValueOnce(false)
    fireEvent.click(screen.getAllByRole('button', { name: '删除' })[0])
    await waitFor(() => expect(confirm).toHaveBeenCalledWith(expect.objectContaining({ destructive: true })))
    expect(deleteInstanceSpy).not.toHaveBeenCalled()

    fireEvent.click(screen.getByRole('button', { name: '接入镜像源' }))
    expect(screen.getByRole('button', { name: '保存镜像源' })).toBeDisabled()

    fireEvent.click(screen.getByRole('button', { name: '取消' }))
    fireEvent.click(screen.getByRole('tab', { name: /项目命名空间授权/ }))
    expect(screen.getByText('战斗服项目')).toBeInTheDocument()
  })

  it('renders read-only project settings overview with admin jump and metadata badges', async () => {
    vi.spyOn(registryApi, 'listBindings').mockResolvedValue(sampleBindings)

    renderWithProviders(<RegistryProjectSettingsPanel projectId="3" onDirtyChange={() => {}} />)

    await screen.findByText('阿里云杭州个人版')
    expect(screen.getByText('前往全局镜像源设置')).toBeInTheDocument()
    expect(screen.getByText('默认：gem_private')).toBeInTheDocument()
    expect(screen.getByText('gem_private')).toBeInTheDocument()
    expect(screen.getByText('game-*')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: '打开镜像中心' })).toBeInTheDocument()
  })
})
