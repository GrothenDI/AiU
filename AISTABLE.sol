// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/**
 * @title AI_USDC_Token
 * @dev 这是一个集成了 TRC-20 标准和 ERC-3009 (Transfer With Authorization) 的稳定币合约。
 * 专门针对 AI 代理支付场景设计，支持免 Gas 支付和高并发随机 Nonce。
 */
contract AIUSDC {
    string public constant name = "AI Native USDC";
    string public constant symbol = "AIUSD";
    uint8 public constant decimals = 6;
    uint256 public totalSupply;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    
    // ERC-3009: 存储已使用的授权 Nonce，防止重放攻击
    mapping(address => mapping(bytes32 => bool)) public authorizationState;

    // EIP-712 域名分隔符
    bytes32 public DOMAIN_SEPARATOR;
    
    // ERC-3009 TypeHash (对应 transferWithAuthorization 函数结构)
    bytes32 public constant TRANSFER_WITH_AUTHORIZATION_TYPEHASH = 
        keccak256("TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)");

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);

    constructor() {
        // Nile 测试网 Chain ID 为 3448148188 (0xCDD13070)
        // 这里的 ChainID 必须准确，否则离线签名将验证失败
        uint256 chainId;
        assembly {
            chainId := chainid()
        }

        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256(bytes("1")),
                chainId,
                address(this)
            )
        );

        // 初始铸造 1 亿枚给部署者用于测试
        _mint(msg.sender, 100000000 * 10**uint256(decimals));
    }

    // --- 标准 TRC-20 逻辑 ---

    function transfer(address to, uint256 value) public returns (bool) {
        _transfer(msg.sender, to, value);
        return true;
    }

    function approve(address spender, uint256 value) public returns (bool) {
        allowance[msg.sender][spender] = value;
        emit Approval(msg.sender, spender, value);
        return true;
    }

    function transferFrom(address from, address to, uint256 value) public returns (bool) {
        require(allowance[from][msg.sender] >= value, "TRC20: insufficient allowance");
        allowance[from][msg.sender] -= value;
        _transfer(from, to, value);
        return true;
    }

    // --- ERC-3009 核心功能 ---

    /**
     * @notice 实现 AI 代理最常用的免 Gas 支付接口
     * @param from 付款人地址
     * @param to 收款人地址
     * @param value 扣款金额
     * @param validAfter 有效起始时间 (Unix Timestamp)
     * @param validBefore 过期时间 (Unix Timestamp)
     * @param nonce 随机生成的 bytes32 唯一编号
     * @param v, r, s EIP-712 签名参数
     */
    function transferWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) public {
        require(block.timestamp > validAfter, "ERC3009: authorization not yet valid");
        require(block.timestamp < validBefore, "ERC3009: authorization expired");
        require(!authorizationState[from][nonce], "ERC3009: authorization already used");

        // 1. 构建 EIP-712 结构化数据哈希
        bytes32 structHash = keccak256(
            abi.encode(
                TRANSFER_WITH_AUTHORIZATION_TYPEHASH,
                from,
                to,
                value,
                validAfter,
                validBefore,
                nonce
            )
        );

        // 2. 结合 Domain Separator 生成最终摘要
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash));

        // 3. 恢复签名者地址
        address signer = ecrecover(digest, v, r, s);
        require(signer != address(0) && signer == from, "ERC3009: invalid signature");

        // 4. 状态变更：标记 Nonce 已用并转账
        authorizationState[from][nonce] = true;
        emit AuthorizationUsed(from, nonce);

        _transfer(from, to, value);
    }

    // --- 内部辅助逻辑 ---

    function _transfer(address from, address to, uint256 value) internal {
        require(from != address(0), "TRC20: transfer from zero");
        require(to != address(0), "TRC20: transfer to zero");
        require(balanceOf[from] >= value, "TRC20: insufficient balance");

        balanceOf[from] -= value;
        balanceOf[to] += value;
        emit Transfer(from, to, value);
    }

    function _mint(address account, uint256 value) internal {
        totalSupply += value;
        balanceOf[account] += value;
        emit Transfer(address(0), account, value);
    }
}
