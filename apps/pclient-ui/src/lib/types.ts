export type ProtectionState =
  | "disabled"
  | "armed"
  | "connecting"
  | "connected"
  | "failed";

export interface Status {
  state: ProtectionState;
  chain_id: string | null;
  detail: string | null;
}

export interface ServiceStatus {
  available: boolean;
  status: Status | null;
  error: string | null;
}

export interface AuthView {
  scheme: "env" | "keyring";
  account: string;
  stored: boolean;
}

export interface HopView {
  index: number;
  protocol: string;
  endpoint: string;
  auth: AuthView | null;
}

export interface ChainView {
  id: string;
  name: string;
  hops: HopView[];
}

export interface ProfileView {
  config_path: string;
  default_chain: string;
  chains: ChainView[];
  warnings: string[];
}
