<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import { onMount } from "svelte";
  import CredentialForm from "./lib/CredentialForm.svelte";
  import type {
    ChainView,
    ProfileView,
    ProtectionState,
    ServiceStatus,
  } from "./lib/types";

  const stateLabels: Record<ProtectionState, string> = {
    disabled: "Protection off",
    armed: "Traffic blocked",
    connecting: "Connecting",
    connected: "Connected",
    failed: "Connection failed",
  };

  let service = $state<ServiceStatus>({
    available: false,
    status: null,
    error: "Checking the local service…",
  });
  let profile = $state<ProfileView | null>(null);
  let configPath = $state("");
  let selectedChain = $state("");
  let busy = $state(false);
  let error = $state("");
  let notice = $state("");

  let selected = $derived<ChainView | null>(
    profile?.chains.find((chain) => chain.id === selectedChain) ?? null,
  );
  let authenticatedHops = $derived(
    selected?.hops.filter((hop) => hop.auth !== null) ?? [],
  );
  let state = $derived(service.status?.state ?? "disabled");
  let canConnect = $derived(
    !busy &&
      service.available &&
      selected !== null &&
      state !== "connected" &&
      state !== "connecting",
  );
  let canDisable = $derived(!busy && service.available && state !== "disabled");

  onMount(() => {
    void initialize();
    const timer = window.setInterval(() => void refreshStatus(true), 2000);
    return () => window.clearInterval(timer);
  });

  async function initialize() {
    try {
      const savedPath = window.localStorage.getItem("pclient.configPath");
      configPath =
        savedPath || (await invoke<string>("default_config_path"));
      await refreshStatus();
      await loadProfile(false);
    } catch (cause) {
      error = String(cause);
    }
  }

  async function refreshStatus(quiet = false) {
    try {
      service = await invoke<ServiceStatus>("get_status");
    } catch (cause) {
      if (!quiet) error = String(cause);
      service = {
        available: false,
        status: null,
        error: String(cause),
      };
    }
  }

  async function loadProfile(showNotice = true) {
    error = "";
    notice = "";
    profile = null;
    selectedChain = "";
    if (!configPath.trim()) {
      error = "Choose a configuration file.";
      return;
    }
    try {
      const loaded = await invoke<ProfileView>("load_profile", {
        configPath: configPath.trim(),
      });
      profile = loaded;
      selectedChain =
        loaded.chains.find((chain) => chain.id === loaded.default_chain)?.id ??
        loaded.chains[0]?.id ??
        "";
      window.localStorage.setItem("pclient.configPath", configPath.trim());
      if (showNotice) notice = "Configuration loaded.";
    } catch (cause) {
      error = String(cause);
    }
  }

  async function connect() {
    if (!selectedChain) return;
    busy = true;
    error = "";
    notice = "";
    try {
      await invoke("connect", {
        configPath: configPath.trim(),
        chainId: selectedChain,
      });
      notice = "Connection request accepted.";
      await refreshStatus();
    } catch (cause) {
      error = String(cause);
    } finally {
      busy = false;
    }
  }

  async function disconnect() {
    busy = true;
    error = "";
    notice = "";
    try {
      await invoke("disconnect");
      notice = "Tunnel stopped. Traffic remains blocked.";
      await refreshStatus();
    } catch (cause) {
      error = String(cause);
    } finally {
      busy = false;
    }
  }

  async function disableProtection() {
    if (
      !window.confirm(
        "Disable protection and allow direct network traffic? Only do this after the tunnel has stopped.",
      )
    ) {
      return;
    }
    busy = true;
    error = "";
    notice = "";
    try {
      await invoke("disable_protection");
      notice = "Protection disabled.";
      await refreshStatus();
    } catch (cause) {
      error = String(cause);
    } finally {
      busy = false;
    }
  }
</script>

<main>
  <header>
    <div>
      <h1>PClient</h1>
      <p class="subtitle">System-wide TCP proxy chain</p>
    </div>
    <span class="state {state}">{stateLabels[state]}</span>
  </header>

  <section class="status" aria-live="polite">
    {#if service.available}
      <p>{service.status?.detail ?? "The local service is running."}</p>
      {#if service.status?.chain_id}
        <p class="muted">Chain: {service.status.chain_id}</p>
      {/if}
    {:else}
      <p class="warning">
        The PClient service is not reachable. Install and start the privileged service
        before connecting.
      </p>
      {#if service.error}<p class="muted">{service.error}</p>{/if}
    {/if}
  </section>

  <section>
    <div class="section-title">
      <h2>Configuration</h2>
      <button
        class="text"
        type="button"
        disabled={!configPath || busy}
        onclick={() => loadProfile()}
      >
        Reload
      </button>
    </div>
    <label class="path">
      <span>Profile file</span>
      <input bind:value={configPath} spellcheck="false" />
    </label>

    {#if profile}
      <label class="path">
        <span>Chain</span>
        <select bind:value={selectedChain}>
          {#each profile.chains as chain}
            <option value={chain.id}>{chain.name}</option>
          {/each}
        </select>
      </label>

      {#if selected}
        <div class="hops">
          {#each selected.hops as hop}
            <div class="hop">
              <div>
                <strong>Hop {hop.index}</strong>
                <span>{hop.protocol}</span>
              </div>
              <code>{hop.endpoint}</code>
            </div>
          {/each}
        </div>

        {#each authenticatedHops as hop}
          <div class="credential-block">
            <h3>Hop {hop.index} authentication</h3>
            {#if hop.auth}
              {#if hop.auth.scheme === "env"}
                <p class="muted">
                  Reads environment variable <code>{hop.auth.account}</code> from the
                  desktop app. Keyring storage is preferred.
                </p>
              {:else}
                <CredentialForm
                  {configPath}
                  chainId={selectedChain}
                  hopIndex={hop.index - 1}
                  stored={hop.auth.stored}
                  onSaved={() => loadProfile(false)}
                />
              {/if}
            {/if}
          </div>
        {/each}

        {#if profile.warnings.length > 0}
          <details>
            <summary>{profile.warnings.length} configuration warning(s)</summary>
            <ul>
              {#each profile.warnings as warning}
                <li>{warning}</li>
              {/each}
            </ul>
          </details>
        {/if}
      {/if}
    {:else}
      <p class="muted">
        No profile is loaded. Copy <code>pclient.example.toml</code> to the path above
        and edit the proxy hops.
      </p>
    {/if}
  </section>

  {#if error}<p class="error">{error}</p>{/if}
  {#if notice}<p class="notice">{notice}</p>{/if}

  <section class="actions">
    <button class="primary" type="button" disabled={!canConnect} onclick={connect}>
      Connect
    </button>
    <button
      type="button"
      disabled={!service.available || busy || state === "disabled"}
      onclick={disconnect}
    >
      Disconnect
    </button>
    <button class="danger" type="button" disabled={!canDisable} onclick={disableProtection}>
      Disable protection
    </button>
  </section>

  <footer>
    <p>
      TCP traffic is routed through the chain. UDP/QUIC is blocked. DNS uses encrypted
      DNS through the proxy.
    </p>
    <p>
      The kill switch stays armed after disconnect, failure and reboot until you
      explicitly disable it.
    </p>
  </footer>
</main>
