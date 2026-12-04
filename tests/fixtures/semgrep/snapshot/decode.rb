require "json"

def decode_marshaled(data)
  Marshal.load(data)
end

def decode_json(data)
  JSON.parse(data)
end
