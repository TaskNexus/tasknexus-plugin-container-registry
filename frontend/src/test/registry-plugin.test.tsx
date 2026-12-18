import { describe, expect, it, vi } from 'vitest'
import { http } from '@tasknexus/plugin-sdk'
import containerRegistryPlugin from '@/index'
import { formatBytes, providerDisplayLabel, registryApi } from '@/service/registry-api'

describe('container_registry plugin contract', () => {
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
})
