require("@nomicfoundation/hardhat-ethers");
require("@nomicfoundation/hardhat-chai-matchers");

const { subtask } = require("hardhat/config");
const {
  TASK_COMPILE_SOLIDITY_GET_SOLC_BUILD
} = require("hardhat/builtin-tasks/task-names");

const SOLC_VERSION = "0.8.28";

// Le compilateur vient du paquet npm "solc", figé dans package-lock.json : la compilation
// fonctionne hors ligne et ne dépend pas de binaries.soliditylang.org.
subtask(TASK_COMPILE_SOLIDITY_GET_SOLC_BUILD, async (args, hre, runSuper) => {
  if (args.solcVersion !== SOLC_VERSION) {
    return runSuper(args);
  }
  return {
    version: SOLC_VERSION,
    longVersion: require("solc").version().replace(".Emscripten.clang", ""),
    compilerPath: require.resolve("solc/soljson.js"),
    isSolcJs: true
  };
});

module.exports = {
  solidity: {
    version: SOLC_VERSION,
    settings: {
      optimizer: { enabled: true, runs: 200 }
    }
  },
  paths: {
    sources: "./contracts",
    tests: "./test",
    cache: "./cache",
    artifacts: "./artifacts"
  },
  networks: {
    hardhat: { chainId: 31337 },
    localhost: { url: process.env.WEB3_PROVIDER_URL || "http://127.0.0.1:8545" }
  }
};
