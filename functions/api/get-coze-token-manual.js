// Cloudflare Pages Function: JWT生成与token交换API
// 路径: /api/get-coze-token-manual

export async function onRequestGet(context) {
    const { request, env } = context;
    
    try {
        // 设置CORS头
        const corsHeaders = {
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Methods': 'GET, OPTIONS',
            'Access-Control-Allow-Headers': 'Content-Type',
        };
        
        // 处理OPTIONS请求（预检请求）
        if (request.method === 'OPTIONS') {
            return new Response(null, {
                status: 200,
                headers: corsHeaders,
            });
        }
        
        // 获取学生ID参数
        const url = new URL(request.url);
        const studentId = url.searchParams.get('student_id');
        
        if (!studentId) {
            return errorResponse('student_id参数是必需的', corsHeaders);
        }
        
        // 验证环境变量
        if (!env.COZE_APP_ID || !env.COZE_KEY_ID || !env.COZE_PRIVATE_KEY) {
            console.error('环境变量缺失:', {
                hasAppId: !!env.COZE_APP_ID,
                hasKeyId: !!env.COZE_KEY_ID,
                hasPrivateKey: !!env.COZE_PRIVATE_KEY
            });
            return errorResponse('服务器配置不完整，请联系管理员', corsHeaders);
        }
        
        console.log('🔑 开始生成JWT，学生ID:', studentId);
        
        // 1. 生成JWT
        const jwt = await createJWT(
            env.COZE_APP_ID,
            env.COZE_KEY_ID,
            'api.coze.cn',
            studentId,
            env.COZE_PRIVATE_KEY
        );
        
        console.log('✅ JWT生成成功');
        
        // 2. 向Coze服务器交换access_token
        const tokenResponse = await fetch('https://api.coze.cn/api/permission/oauth2/token', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${jwt}`
            },
            body: JSON.stringify({
                duration_seconds: 86399, // 24小时
                grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer'
            })
        });
        
        if (!tokenResponse.ok) {
            const errorText = await tokenResponse.text();
            console.error('❌ Coze服务器返回错误:', {
                status: tokenResponse.status,
                statusText: tokenResponse.statusText,
                error: errorText
            });
            return errorResponse(`Coze服务器错误: ${tokenResponse.status} ${tokenResponse.statusText}`, corsHeaders);
        }
        
        const tokenData = await tokenResponse.json();
        
        if (!tokenData.access_token) {
            console.error('❌ Coze服务器返回数据异常:', tokenData);
            return errorResponse('Coze服务器返回数据异常', corsHeaders);
        }
        
        console.log('✅ Token交换成功，有效期:', tokenData.expires_in, '秒');
        
        // 3. 返回给前端
        return new Response(JSON.stringify({
            access_token: tokenData.access_token,
            expires_in: tokenData.expires_in,
            session_name: studentId,
            success: true
        }), {
            status: 200,
            headers: {
                'Content-Type': 'application/json',
                ...corsHeaders
            }
        });
        
    } catch (error) {
        console.error('❌ 服务器内部错误:', error);
        return errorResponse(`服务器内部错误: ${error.message}`, corsHeaders);
    }
}

// 生成JWT的核心函数
async function createJWT(appId, keyId, audience, studentId, privateKeyPEM) {
    // JWT头部
    const header = {
        alg: 'RS256',
        typ: 'JWT',
        kid: keyId
    };
    
    // JWT载荷（payload）
    const currentTime = Math.floor(Date.now() / 1000);
    const payload = {
        iss: appId,
        aud: audience,
        iat: currentTime,
        exp: currentTime + 3600, // 1小时过期
        jti: `${studentId}-${Date.now()}-${Math.random().toString(36).substring(2, 15)}`,
        session_name: studentId  // 🔑 会话隔离的核心字段
    };
    
    // Base64编码头部和载荷
    const base64Header = base64UrlEncode(JSON.stringify(header));
    const base64Payload = base64UrlEncode(JSON.stringify(payload));
    
    // 创建签名内容
    const signingInput = `${base64Header}.${base64Payload}`;
    
    // 使用私钥进行RS256签名
    const signature = await signRS256(signingInput, privateKeyPEM);
    
    // 组合完整的JWT
    return `${signingInput}.${signature}`;
}

// Base64 URL安全编码
function base64UrlEncode(str) {
    return btoa(str)
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');
}

// RS256签名函数
async function signRS256(data, privateKeyPEM) {
    try {
        // 清理私钥格式
        const cleanedKey = privateKeyPEM
            .replace('-----BEGIN PRIVATE KEY-----', '')
            .replace('-----END PRIVATE KEY-----', '')
            .replace(/\s/g, '');
        
        // 将Base64私钥转换为ArrayBuffer
        const privateKeyBuffer = Uint8Array.from(atob(cleanedKey), c => c.charCodeAt(0));
        
        // 导入私钥
        const algorithm = {
            name: 'RSASSA-PKCS1-v1_5',
            hash: { name: 'SHA-256' }
        };
        
        const cryptoKey = await crypto.subtle.importKey(
            'pkcs8',
            privateKeyPEM.includes('BEGIN PRIVATE KEY') ? 
                privateKeyBuffer : 
                await convertPEMToArrayBuffer(privateKeyPEM),
            algorithm,
            false,
            ['sign']
        );
        
        // 对数据进行签名
        const signature = await crypto.subtle.sign(
            algorithm,
            cryptoKey,
            new TextEncoder().encode(data)
        );
        
        // 将签名转换为Base64 URL安全格式
        return base64UrlEncode(String.fromCharCode(...new Uint8Array(signature)));
        
    } catch (error) {
        console.error('❌ JWT签名失败:', error);
        throw new Error(`JWT签名失败: ${error.message}`);
    }
}

// PEM格式转换辅助函数
async function convertPEMToArrayBuffer(pem) {
    // 处理PEM格式的私钥
    const pemHeader = '-----BEGIN PRIVATE KEY-----';
    const pemFooter = '-----END PRIVATE KEY-----';
    
    if (pem.includes(pemHeader)) {
        const base64 = pem
            .replace(pemHeader, '')
            .replace(pemFooter, '')
            .replace(/\s/g, '');
        
        return Uint8Array.from(atob(base64), c => c.charCodeAt(0));
    }
    
    throw new Error('不支持的私钥格式');
}

// 错误响应函数
function errorResponse(message, corsHeaders) {
    return new Response(JSON.stringify({
        error: message,
        success: false
    }), {
        status: 400,
        headers: {
            'Content-Type': 'application/json',
            ...corsHeaders
        }
    });
}