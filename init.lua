local json = require("chatterino.json");

local seen = {}

c2.register_command("/encrypt", function(ctx)
    local user = ctx.words[2]
    if not user then
        ctx.channel:add_system_message("Usage: /encrypt <user> <message>")
        return
    end
    local message = table.concat(ctx.words, " ", 3)
    if message == "" then
        ctx.channel:add_system_message("Error: No message provided.")
        return
    end
    local payload = json.stringify({
        user = user,
        message = message
    })
    local req = c2.HTTPRequest.create(c2.HTTPMethod.Post, "http://127.0.0.1:3000/encrypt")
    req:set_header("Content-Type", "application/json")
    req:set_payload(payload)
    req:on_success(function(res)
        local encrypted = res:data()
        local ok = pcall(json.parse, encrypted)
        if not ok then
            ctx.channel:add_system_message("Invalid encryption_response")
            return
        end
        --ctx.channel.send_message("ENC:" .. encrypted)
        ctx.channel:add_system_message("ENC:" .. encrypted)
    end)
    req:on_error(function(res)
        ctx.channel:add_system_message("Encryption failed: " .. res:error())
    end)
    req:execute()
end)
c2.register_command("/addkey", function(ctx)
    local user = ctx.words[2]
    if not user then
        ctx.channel:add_system_message("Usage: /addkey <user> <publickey>")
        return
    end
    local key = table.concat(ctx.words, " ", 3)
    if key == "" then
        ctx.channel:add_system_message("Error: No key provided.")
        return
    end
    local payload = json.stringify({
        user = user,
        key = key
    })
    local req = c2.HTTPRequest.create(c2.HTTPMethod.Post, "http://127.0.0.1:3000/add-public-key")
    req:set_header("Content-Type", "application/json")
    req:set_payload(payload)
    req:on_success(function(_)
        ctx.channel:add_system_message("✅ Key added for " .. user)
    end)
    req:on_error(function(res)
        ctx.channel:add_system_message("❌ Failed to add key: " .. res:error())
    end)
    req:execute()
end)
local function decryptMessage(channel, msg)
    if seen[msg.id] then return end
    seen[msg.id] = true
    local text = msg.message_text
    if not text then return end
    if not text:find("^ENC:") then
        return
    end
    local jsonStr = text:sub(5)
    -- Validate JSON before sending
    local ok, parsed = pcall(json.parse, jsonStr)
    if not ok then
        return
    end
    local req = c2.HTTPRequest.create(c2.HTTPMethod.Post, "http://127.0.0.1:3000/decrypt")
    req:set_header("Content-Type", "application/json")
    req:set_payload(jsonStr)
    req:on_success(function(res)
        local decrypted = res:data()
        channel:add_system_message("🔓 Decrypted: " .. decrypted)
    end)
    req:on_error(function(res)
        channel:add_system_message("Decryption failed: " .. res:error())
    end)
    req:execute()
end

local function attachToChannel(channel)
    channel:on_message_appended(function(msg)
        decryptMessage(channel, msg)
    end)
end

for _, win in ipairs(c2.windows:all()) do
    for i = 0, win.notebook.page_count - 1 do
        local page = win.notebook:page_at(i)
        if page then
            for _, split in ipairs(page:splits()) do
                attachToChannel(split.channel)
            end
        end
    end
end
