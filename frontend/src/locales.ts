export const registryLocale = {
  zh: {
    pluginNav: {
      group: '云原生',
      registry: '镜像中心',
    },
    workflow: {
      stageGroup: '容器镜像中心',
      paramImageTag: '容器镜像版本（Tag）',
    },
  },
  en: {
    pluginNav: {
      group: 'Cloud Native',
      registry: 'Container Registry',
    },
    workflow: {
      stageGroup: 'Container Registry',
      paramImageTag: 'Container Image Tag',
    },
  },
}

export const registrySettingsLocale = {
  zh: {
    nav: {
      general: '镜像源实例与授权',
      project: '容器镜像中心',
    },
    generalTitle: '容器镜像中心 · 多源实例与命名空间授权',
    generalDescription: '基于通用 Adapter 架构统一管理阿里云 ACR（个人版 / 企业版 EE）及标准 OCI Registry 凭据与项目访问白名单。',
    projectTitle: '容器镜像中心授权',
    projectDescription: '查看当前项目已授权访问的镜像源实例与命名空间白名单。',
  },
  en: {
    nav: {
      general: 'Registries & Access',
      project: 'Container Registry',
    },
    generalTitle: 'Container Registry · Multi-Provider Instances & Access',
    generalDescription: 'Manage encrypted Aliyun ACR Personal/Enterprise and OCI V2 credentials with per-project namespace isolation.',
    projectTitle: 'Container Registry Access',
    projectDescription: 'Inspect authorized container registry instances and namespace allowlists for this project.',
  },
}
