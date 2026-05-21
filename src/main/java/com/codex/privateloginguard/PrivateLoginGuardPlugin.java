package com.codex.privateloginguard;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import run.halo.app.plugin.BasePlugin;
import run.halo.app.plugin.PluginContext;

@Component
public class PrivateLoginGuardPlugin extends BasePlugin {

    private static final Logger log = LoggerFactory.getLogger(PrivateLoginGuardPlugin.class);

    public PrivateLoginGuardPlugin(PluginContext pluginContext) {
        super(pluginContext);
    }

    @Override
    public void start() {
        log.info("Private Login Guard started.");
    }

    @Override
    public void stop() {
        log.info("Private Login Guard stopped.");
    }
}
