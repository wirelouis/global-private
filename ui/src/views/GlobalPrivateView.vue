<script setup lang="ts">
import { ref } from "vue";
import {
  VButton,
  VCard,
  VDescription,
  VDescriptionItem,
  VPageHeader,
  VSpace,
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
        <span>请在插件设置中确认私密访问已开启，并使用无痕窗口验证。</span>
      </div>

      <VDescription>
        <VDescriptionItem label="访问规则">
          未登录浏览页面时跳转登录，内容 API 和本地附件拒绝匿名访问。
        </VDescriptionItem>
        <VDescriptionItem label="白名单模式">
          可仅允许指定用户名访问；超级管理员保留恢复权限。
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
