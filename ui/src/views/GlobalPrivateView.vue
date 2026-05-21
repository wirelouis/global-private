<script setup lang="ts">
import { ref } from "vue";
import {
  VButton,
  VCard,
  VDescription,
  VDescriptionItem,
  VPageHeader,
  VSpace,
  VStatusDot,
  VTag
} from "@halo-dev/components";

const settingsVisible = ref(false);
</script>

<template>
  <div class="global-private-page">
    <VPageHeader title="全局私密">
      <template #actions>
        <VSpace>
          <VTag color="success">工具</VTag>
          <VButton type="secondary" @click="settingsVisible = true">
            打开插件设置
          </VButton>
        </VSpace>
      </template>
    </VPageHeader>

    <VCard>
      <div class="status-row">
        <VStatusDot status="success" />
        <span>插件启用后会拦截未登录访问。</span>
      </div>

      <VDescription>
        <VDescriptionItem label="访问规则">
          未登录访问任意页面自动跳转到 /login，登录后回到原始访问页
        </VDescriptionItem>
        <VDescriptionItem label="白名单模式">
          可在插件设置中开启，仅允许指定账号访问
        </VDescriptionItem>
        <VDescriptionItem label="作者">
          FrostLeaf
        </VDescriptionItem>
        <VDescriptionItem label="问题反馈">
          3366207547@163.com
        </VDescriptionItem>
      </VDescription>
    </VCard>

    <PluginDetailModal
      v-if="settingsVisible"
      name="global-private"
      @close="settingsVisible = false"
    />
  </div>
</template>

<style scoped>
.global-private-page {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.status-row {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 16px;
}
</style>
