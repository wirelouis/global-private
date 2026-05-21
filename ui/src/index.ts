import { IconToolsFill } from "@halo-dev/components";
import { definePlugin } from "@halo-dev/ui-shared";
import { markRaw } from "vue";
import GlobalPrivateView from "./views/GlobalPrivateView.vue";

export default definePlugin({
  routes: [
    {
      parentName: "ToolsRoot",
      route: {
        path: "global-private",
        name: "GlobalPrivate",
        component: GlobalPrivateView,
        meta: {
          title: "全局私密",
          searchable: true,
          permissions: [],
          menu: {
            name: "全局私密",
            group: "tool",
            icon: markRaw(IconToolsFill),
            priority: 40
          }
        }
      }
    }
  ]
});
