library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity fw_accel_axi_lite is
  generic (
    C_S_AXI_DATA_WIDTH : integer := 32;
    C_S_AXI_ADDR_WIDTH : integer := 16
  );
  port (
    s_axi_aclk    : in  std_logic;
    s_axi_aresetn : in  std_logic;

    s_axi_awaddr  : in  std_logic_vector(C_S_AXI_ADDR_WIDTH-1 downto 0);
    s_axi_awvalid : in  std_logic;
    s_axi_awready : out std_logic;

    s_axi_wdata   : in  std_logic_vector(C_S_AXI_DATA_WIDTH-1 downto 0);
    s_axi_wstrb   : in  std_logic_vector((C_S_AXI_DATA_WIDTH/8)-1 downto 0);
    s_axi_wvalid  : in  std_logic;
    s_axi_wready  : out std_logic;

    s_axi_bvalid  : out std_logic;
    s_axi_bresp   : out std_logic_vector(1 downto 0);
    s_axi_bready  : in  std_logic;

    s_axi_araddr  : in  std_logic_vector(C_S_AXI_ADDR_WIDTH-1 downto 0);
    s_axi_arvalid : in  std_logic;
    s_axi_arready : out std_logic;

    s_axi_rdata   : out std_logic_vector(C_S_AXI_DATA_WIDTH-1 downto 0);
    s_axi_rresp   : out std_logic_vector(1 downto 0);
    s_axi_rvalid  : out std_logic;
    s_axi_rready  : in  std_logic
  );
end entity;

architecture rtl of fw_accel_axi_lite is

  constant MAX_RULES : integer := 8;
  constant MAX_PACKET_WORDS : integer := 384;
  constant TIMEOUT_MAX : unsigned(15 downto 0) := x"1FFF";
  
  constant FAST_TIMEOUT_MAX : unsigned(15 downto 0) := x"0FFF";
  
  type u32_array is array (natural range <>) of unsigned(31 downto 0);
  type u16_array is array (natural range <>) of unsigned(15 downto 0);
  type sl_array is array (natural range <>) of std_logic;
  type packet_buffer_t is array (0 to MAX_PACKET_WORDS-1) of std_logic_vector(31 downto 0);
  
  constant ZERO_U32 : unsigned(31 downto 0) := (others => '0');
  
  signal awready_i : std_logic;
  signal wready_i  : std_logic;
  signal bvalid_i  : std_logic;
  signal arready_i : std_logic;
  signal rvalid_i  : std_logic;
  signal rdata_i   : std_logic_vector(31 downto 0);
  
  signal ctrl_enable      : std_logic := '0';
  signal ctrl_process     : std_logic := '0';
  signal ctrl_clear_stats : std_logic := '0';
  signal status_ready     : std_logic := '1';
  signal status_decision_valid : std_logic := '0';
  signal status_decision  : std_logic := '0';
  signal status_processing : std_logic := '0';
  
  signal packet_length    : unsigned(15 downto 0) := (others => '0');
  signal packet_buffer    : packet_buffer_t := (others => (others => '0'));
  signal packets_processed : unsigned(31 downto 0) := (others => '0');
  signal packets_dropped  : unsigned(31 downto 0) := (others => '0');
  signal packets_passed   : unsigned(31 downto 0) := (others => '0');
  
  signal parsed_dst_ip    : unsigned(31 downto 0) := (others => '0');
  signal parsed_dst_port  : unsigned(15 downto 0) := (others => '0');
  signal parsed_protocol  : unsigned(7 downto 0) := (others => '0');
  signal rule_matched     : unsigned(7 downto 0) := (others => '0');
  signal parse_state_debug : unsigned(7 downto 0) := (others => '0');
  
  signal rule_ip      : u32_array(0 to MAX_RULES-1) := (others => (others => '0'));
  signal rule_port    : u16_array(0 to MAX_RULES-1) := (others => (others => '0'));
  signal rule_valid   : sl_array(0 to MAX_RULES-1) := (others => '0');
  signal rule_match_d : sl_array(0 to MAX_RULES-1) := (others => '0');
  signal rule_ip_wild : sl_array(0 to MAX_RULES-1) := (others => '0');
  signal rule_action  : sl_array(0 to MAX_RULES-1) := (others => '0');
  
  type process_state_t is (IDLE, PARSING, DECIDING, DONE);
  signal process_state : process_state_t := IDLE;
  
  signal fast_path_enabled : std_logic := '0';
  signal pipeline_ready : std_logic := '0';
  
  type parse_state_t is (
    PARSE_ETH_DST,
    PARSE_ETH_SRC,
    PARSE_ETH_TYPE,
    PARSE_IP_VER_IHL,
    PARSE_IP_TOS,
    PARSE_IP_LEN,
    PARSE_IP_ID,
    PARSE_IP_FLAGS,
    PARSE_IP_TTL,
    PARSE_IP_PROTO,
    PARSE_IP_CHECKSUM,
    PARSE_IP_SRC,
    PARSE_IP_DST,
    PARSE_IP_OPTIONS,
    PARSE_TCP_SPORT,
    PARSE_TCP_DPORT,
    PARSE_DONE,
    PARSE_FAIL
  );
  
  signal have_key : std_logic := '0';
  signal decision_made : std_logic := '0';
  signal timeout_counter : unsigned(15 downto 0) := (others => '0');
  
  signal parse_state       : parse_state_t := PARSE_ETH_DST;
  signal parse_counter     : unsigned(7 downto 0) := (others => '0');
  signal byte_position     : unsigned(15 downto 0) := (others => '0');
  signal eth_type          : unsigned(15 downto 0) := (others => '0');
  signal ip_version        : unsigned(3 downto 0) := (others => '0');
  signal ip_header_len     : unsigned(3 downto 0) := (others => '0');
  signal ip_protocol_int   : unsigned(7 downto 0) := (others => '0');
  signal ip_options_remaining : unsigned(7 downto 0) := (others => '0');

  signal src_ip            : unsigned(31 downto 0) := (others => '0');
  signal dst_ip            : unsigned(31 downto 0) := (others => '0');
  signal src_port          : unsigned(15 downto 0) := (others => '0');
  signal dst_port          : unsigned(15 downto 0) := (others => '0');
  
  function get_packet_byte(packet_word : std_logic_vector(31 downto 0); byte_idx : integer) return unsigned is
    variable b : unsigned(7 downto 0);
  begin
    case byte_idx is
      when 0 => b := unsigned(packet_word(31 downto 24));
      when 1 => b := unsigned(packet_word(23 downto 16));
      when 2 => b := unsigned(packet_word(15 downto 8));
      when 3 => b := unsigned(packet_word(7 downto 0));
      when others => b := (others => '0');
    end case;
    return b;
  end function;

begin

  s_axi_awready <= awready_i;
  s_axi_wready  <= wready_i;
  s_axi_bvalid  <= bvalid_i;
  s_axi_bresp   <= "00";
  s_axi_arready <= arready_i;
  s_axi_rvalid  <= rvalid_i;
  s_axi_rdata   <= rdata_i;
  s_axi_rresp   <= "00";
  
  axi_write_proc : process(s_axi_aclk)
    variable addr_v : unsigned(C_S_AXI_ADDR_WIDTH-1 downto 0);
    variable rule_idx : integer;
  begin
    if rising_edge(s_axi_aclk) then
      if s_axi_aresetn = '0' then
        awready_i <= '0';
        wready_i <= '0';
        bvalid_i <= '0';
        ctrl_enable <= '0';
        ctrl_process <= '0';
        ctrl_clear_stats <= '0';
        packet_length <= (others => '0');
        for i in 0 to MAX_RULES-1 loop
          rule_valid(i) <= '0';
          rule_ip(i) <= (others => '0');
          rule_port(i) <= (others => '0');
          rule_match_d(i) <= '0';
          rule_ip_wild(i) <= '0';
          rule_action(i) <= '0';
        end loop;
      else
        if s_axi_awvalid = '1' and s_axi_wvalid = '1' and awready_i = '0' and wready_i = '0' then
          awready_i <= '1';
          wready_i <= '1';
          
          addr_v := unsigned(s_axi_awaddr);
          
          case addr_v is
            when x"0000" =>
              ctrl_enable <= s_axi_wdata(0);
              ctrl_process <= s_axi_wdata(1);
              ctrl_clear_stats <= s_axi_wdata(2);
              
            when x"0008" =>
              packet_length <= unsigned(s_axi_wdata(15 downto 0));
              
            when others =>
              if addr_v >= x"0100" and addr_v <= x"06FF" then
                packet_buffer(to_integer((addr_v - x"0100") / 4)) <= s_axi_wdata;
              elsif addr_v >= x"1000" then
                rule_idx := to_integer((addr_v - x"1000") / 8);
                if rule_idx < MAX_RULES then
                  if addr_v(2) = '0' then
                    rule_ip(rule_idx) <= unsigned(s_axi_wdata);
                  else
                    rule_port(rule_idx) <= unsigned(s_axi_wdata(15 downto 0));
                    rule_valid(rule_idx) <= s_axi_wdata(16);
                    rule_ip_wild(rule_idx) <= s_axi_wdata(22);
                    rule_match_d(rule_idx) <= s_axi_wdata(23);
                    rule_action(rule_idx) <= s_axi_wdata(24);
                  end if;
                end if;
              end if;
          end case;
          
        elsif awready_i = '1' then
          awready_i <= '0';
          wready_i <= '0';
          bvalid_i <= '1';
        elsif bvalid_i = '1' and s_axi_bready = '1' then
          bvalid_i <= '0';
        end if;
        
        if ctrl_process = '1' then
          ctrl_process <= '0';
        end if;
        if ctrl_clear_stats = '1' then
          ctrl_clear_stats <= '0';
        end if;
        
      end if;
    end if;
  end process;

  axi_read_proc : process(s_axi_aclk)
    variable addr_v : unsigned(C_S_AXI_ADDR_WIDTH-1 downto 0);
    variable rule_idx : integer;
  begin
    if rising_edge(s_axi_aclk) then
      if s_axi_aresetn = '0' then
        arready_i <= '0';
        rvalid_i <= '0';
        rdata_i <= (others => '0');
      else
        if s_axi_arvalid = '1' and arready_i = '0' then
          arready_i <= '1';
          addr_v := unsigned(s_axi_araddr);
          
          case addr_v is
            when x"0000" =>
              rdata_i <= (31 downto 3 => '0') & ctrl_clear_stats & ctrl_process & ctrl_enable;
              
            when x"0004" =>
              rdata_i <= (31 downto 4 => '0') & status_processing & status_decision & 
                        status_decision_valid & status_ready;
              
            when x"0008" =>
              rdata_i <= (31 downto 16 => '0') & std_logic_vector(packet_length);
              
            when x"000C" =>
              rdata_i <= std_logic_vector(packets_processed);
              
            when x"0010" =>
              rdata_i <= std_logic_vector(packets_dropped);
              
            when x"0014" =>
              rdata_i <= std_logic_vector(packets_passed);
              
            when x"0200" =>
              rdata_i <= std_logic_vector(parsed_dst_ip);
              
            when x"0204" =>
              rdata_i <= (31 downto 16 => '0') & std_logic_vector(parsed_dst_port);
              
            when x"0208" =>
              rdata_i <= (31 downto 8 => '0') & std_logic_vector(parsed_protocol);
              
            when x"020C" =>
              rdata_i <= (31 downto 8 => '0') & std_logic_vector(rule_matched);
              
            when x"0210" =>
              rdata_i <= (31 downto 8 => '0') & std_logic_vector(parse_state_debug);
              
            when others =>
              if addr_v >= x"0100" and addr_v <= x"06FF" then
                rdata_i <= packet_buffer(to_integer((addr_v - x"0100") / 4));
              elsif addr_v >= x"1000" then
                rule_idx := to_integer((addr_v - x"1000") / 8);
                if rule_idx < MAX_RULES then
                  if addr_v(2) = '0' then
                    rdata_i <= std_logic_vector(rule_ip(rule_idx));
                  else
                    rdata_i <= "0000000" & rule_action(rule_idx) & rule_match_d(rule_idx) & rule_ip_wild(rule_idx) &
                               "00000" & rule_valid(rule_idx) & std_logic_vector(rule_port(rule_idx));
                  end if;
                else
                  rdata_i <= (others => '0');
                end if;
              else
                rdata_i <= (others => '0');
              end if;
          end case;
          
        elsif arready_i = '1' then
          arready_i <= '0';
          rvalid_i <= '1';
        elsif rvalid_i = '1' and s_axi_rready = '1' then
          rvalid_i <= '0';
        end if;
      end if;
    end if;
  end process;

  packet_proc : process(s_axi_aclk)
    variable lane_b : unsigned(7 downto 0);
    variable match : std_logic;
    variable sel_ip : unsigned(31 downto 0);
    variable sel_pt : unsigned(15 downto 0);
    variable word_idx : integer;
    variable byte_in_word : integer;
  begin
    if rising_edge(s_axi_aclk) then
      if s_axi_aresetn = '0' then
        process_state <= IDLE;
        status_ready <= '1';
        status_decision_valid <= '0';
        status_decision <= '0';
        status_processing <= '0';
        have_key <= '0';
        decision_made <= '0';
        
        parse_state <= PARSE_ETH_DST;
        parse_counter <= (others => '0');
        byte_position <= (others => '0');
        eth_type <= (others => '0');
        ip_version <= (others => '0');
        ip_header_len <= (others => '0');
        ip_protocol_int <= (others => '0');
        ip_options_remaining <= (others => '0');
        src_ip <= (others => '0');
        dst_ip <= (others => '0');
        src_port <= (others => '0');
        dst_port <= (others => '0');
        
        parsed_dst_ip <= (others => '0');
        parsed_dst_port <= (others => '0');
        parsed_protocol <= (others => '0');
        rule_matched <= (others => '0');
        parse_state_debug <= (others => '0');
        
        packets_processed <= (others => '0');
        packets_dropped <= (others => '0');
        packets_passed <= (others => '0');
      else
        
        if ctrl_clear_stats = '1' then
          packets_processed <= (others => '0');
          packets_dropped <= (others => '0');
          packets_passed <= (others => '0');
        end if;
        
        if process_state /= IDLE then
          timeout_counter <= timeout_counter + 1;
          if (packet_length <= to_unsigned(128, 16) and timeout_counter = FAST_TIMEOUT_MAX) or
             (timeout_counter = TIMEOUT_MAX) then
            process_state <= IDLE;
            status_ready <= '1';
            status_processing <= '0';
            status_decision_valid <= '0';
            timeout_counter <= (others => '0');
          end if;
        else
          timeout_counter <= (others => '0');
        end if;
        
        case process_state is
          when IDLE =>
            status_ready <= '1';
            status_processing <= '0';
            
            if ctrl_process = '1' and ctrl_enable = '1' then
              process_state <= PARSING;
              status_ready <= '0';
              status_processing <= '1';
              status_decision_valid <= '0';
              have_key <= '0';
              decision_made <= '0';
              
              parse_state <= PARSE_ETH_DST;
              parse_counter <= (others => '0');
              byte_position <= (others => '0');
              eth_type <= (others => '0');
              ip_version <= (others => '0');
              ip_header_len <= (others => '0');
              ip_protocol_int <= (others => '0');
              ip_options_remaining <= (others => '0');
              src_ip <= (others => '0');
              dst_ip <= (others => '0');
              src_port <= (others => '0');
              dst_port <= (others => '0');
              
              parse_state_debug <= x"01";
            end if;
            
          when PARSING =>
            if byte_position < packet_length and have_key = '0' and 
               parse_state /= PARSE_FAIL and parse_state /= PARSE_DONE then
               
              word_idx := to_integer(byte_position) / 4;
              byte_in_word := to_integer(byte_position) mod 4;
              
              if word_idx < MAX_PACKET_WORDS then
                lane_b := get_packet_byte(packet_buffer(word_idx), byte_in_word);
              else
                lane_b := (others => '0');
              end if;
              
              case parse_state is
                when PARSE_ETH_DST =>
                  if parse_counter(6 downto 0) >= 5 then
                    parse_state <= PARSE_ETH_SRC;
                    parse_counter(6 downto 0) <= (others => '0');
                    byte_position <= byte_position + (6 - parse_counter(6 downto 0));
                  else
                    parse_counter(6 downto 0) <= parse_counter(6 downto 0) + 1;
                    byte_position <= byte_position + 1;
                  end if;
                  
                when PARSE_ETH_SRC =>
                  if parse_counter(6 downto 0) >= 5 then
                    parse_state <= PARSE_ETH_TYPE;
                    parse_counter(6 downto 0) <= (others => '0');
                    byte_position <= byte_position + (6 - parse_counter(6 downto 0));
                  else
                    parse_counter(6 downto 0) <= parse_counter(6 downto 0) + 1;
                    byte_position <= byte_position + 1;
                  end if;
                    
                when PARSE_ETH_TYPE =>
                  if parse_counter(0) = '0' then
                    eth_type(15 downto 8) <= lane_b;
                    parse_counter(0) <= '1';
                    byte_position <= byte_position + 1;
                  else
                    eth_type(7 downto 0) <= lane_b;
                    if eth_type(15 downto 8) = x"08" and lane_b = x"00" then
                      parse_state <= PARSE_IP_VER_IHL;
                    else
                      parse_state <= PARSE_FAIL;
                    end if;
                    parse_counter(6 downto 0) <= (others => '0');
                    byte_position <= byte_position + 1;
                  end if;
                  
                when PARSE_IP_VER_IHL =>
                  ip_version <= lane_b(7 downto 4);
                  ip_header_len <= lane_b(3 downto 0);
                  if lane_b(7 downto 4) = x"4" then
                    parse_state <= PARSE_IP_TOS;
                    if unsigned(lane_b(3 downto 0)) > 5 then
                      ip_options_remaining <= to_unsigned((to_integer(unsigned(lane_b(3 downto 0))) - 5) * 4, 8);
                    else
                      ip_options_remaining <= (others => '0');
                    end if;
                  else
                    parse_state <= PARSE_FAIL;
                  end if;
                  
                when PARSE_IP_TOS =>
                  parse_state <= PARSE_IP_LEN;
                  
                when PARSE_IP_LEN =>
                  if parse_counter(0) = '1' then
                    parse_state <= PARSE_IP_ID;
                    parse_counter(6 downto 0) <= (others => '0'); 
                  else
                    parse_counter(0) <= '1';
                  end if;
                  
                when PARSE_IP_ID =>
                  if parse_counter(0) = '1' then
                    parse_state <= PARSE_IP_FLAGS;
                    parse_counter(6 downto 0) <= (others => '0'); 
                  else
                    parse_counter(0) <= '1';
                  end if;
                  
                when PARSE_IP_FLAGS =>
                  if parse_counter(0) = '1' then
                    parse_state <= PARSE_IP_TTL;
                    parse_counter(6 downto 0) <= (others => '0'); 
                  else
                    parse_counter(0) <= '1';
                  end if;
                  
                when PARSE_IP_TTL =>
                  parse_state <= PARSE_IP_PROTO;
                  
                when PARSE_IP_PROTO =>
                  ip_protocol_int <= lane_b;
                  parsed_protocol <= lane_b;
                  if lane_b = x"06" or lane_b = x"11" then
                    parse_state <= PARSE_IP_CHECKSUM;
                  else
                    parse_state <= PARSE_FAIL;
                  end if;
                  
                when PARSE_IP_CHECKSUM =>
                  if parse_counter(0) = '1' then
                    parse_state <= PARSE_IP_SRC;
                    parse_counter(6 downto 0) <= (others => '0'); 
                  else
                    parse_counter(0) <= '1';
                  end if;
                  
                when PARSE_IP_SRC =>
                  case parse_counter(1 downto 0) is
                    when "00" => src_ip(31 downto 24) <= lane_b;
                    when "01" => src_ip(23 downto 16) <= lane_b;
                    when "10" => src_ip(15 downto 8) <= lane_b;
                    when "11" => src_ip(7 downto 0) <= lane_b;
                    when others => null;
                  end case;
                  if parse_counter(1 downto 0) = "11" then
                    parse_state <= PARSE_IP_DST;
                    parse_counter(6 downto 0) <= (others => '0'); 
                  else
                    parse_counter(1 downto 0) <= parse_counter(1 downto 0) + 1;
                  end if;
                  
                when PARSE_IP_DST =>
                  case parse_counter(1 downto 0) is
                    when "00" => dst_ip(31 downto 24) <= lane_b;
                    when "01" => dst_ip(23 downto 16) <= lane_b;
                    when "10" => dst_ip(15 downto 8) <= lane_b;
                    when "11" => dst_ip(7 downto 0) <= lane_b;
                    when others => null;
                  end case;
                  if parse_counter(1 downto 0) = "11" then
                    parsed_dst_ip <= dst_ip(31 downto 24) & dst_ip(23 downto 16) & dst_ip(15 downto 8) & lane_b;
                    if ip_options_remaining = 0 then
                      parse_state <= PARSE_TCP_SPORT;
                    else
                      parse_state <= PARSE_IP_OPTIONS;
                    end if;
                    parse_counter(6 downto 0) <= (others => '0'); 
                  else
                    parse_counter(1 downto 0) <= parse_counter(1 downto 0) + 1;
                  end if;
                  
                when PARSE_IP_OPTIONS =>
                  if ip_options_remaining = 1 then
                    parse_state <= PARSE_TCP_SPORT;
                    ip_options_remaining <= (others => '0');
                  else
                    ip_options_remaining <= ip_options_remaining - 1;
                  end if;
                  
                when PARSE_TCP_SPORT =>
                  if parse_counter(0) = '0' then
                    src_port(15 downto 8) <= lane_b;
                    parse_counter(0) <= '1';
                  else
                    src_port(7 downto 0) <= lane_b;
                    parse_state <= PARSE_TCP_DPORT;
                    parse_counter(6 downto 0) <= (others => '0'); 
                  end if;
                  
                when PARSE_TCP_DPORT =>
                  if parse_counter(0) = '0' then
                    dst_port(15 downto 8) <= lane_b;
                    parse_counter(0) <= '1';
                  else
                    dst_port(7 downto 0) <= lane_b;
                    parsed_dst_port <= dst_port(15 downto 8) & lane_b;
                    parse_state <= PARSE_DONE;
                    have_key <= '1';
                    process_state <= DECIDING;
                    parse_state_debug <= x"02";
                  end if;
                  
                when PARSE_DONE =>
                  null;
                  
                when PARSE_FAIL =>
                  process_state <= DONE;
                  parse_state_debug <= x"FF";
                  
              end case;
              
              byte_position <= byte_position + 1;
              
            elsif byte_position >= packet_length then
              process_state <= DONE;
              parse_state_debug <= x"FE";
            end if;
            
          when DECIDING =>
            if have_key = '1' and decision_made = '0' then
              decision_made <= '1';
              status_decision_valid <= '1';
              
              status_decision <= '0';
              rule_matched <= x"FF";
              
              if ctrl_enable = '1' then
                for i in 0 to MAX_RULES-1 loop
                  if rule_valid(i) = '1' then
                    match := '0';
                    
                    if rule_match_d(i) = '1' then
                      sel_ip := dst_ip;
                      sel_pt := dst_port;
                    else
                      sel_ip := src_ip;
                      sel_pt := src_port;
                    end if;
                    
                    if rule_ip_wild(i) = '1' or rule_ip(i) = ZERO_U32 or rule_ip(i) = sel_ip then
                      if rule_port(i) = x"0000" or rule_port(i) = sel_pt then
                        match := '1';
                      end if;
                    end if;
                    
                    if match = '1' then
                      status_decision <= rule_action(i);
                      rule_matched <= to_unsigned(i, 8);
                      exit;
                    end if;
                  end if;
                end loop;
              else
                status_decision <= '1';
              end if;
              
              if ctrl_clear_stats = '0' then
                packets_processed <= packets_processed + 1;
                if status_decision = '1' then
                  packets_passed <= packets_passed + 1;
                else
                  packets_dropped <= packets_dropped + 1;
                end if;
              end if;
              
              process_state <= DONE;
              parse_state_debug <= x"03";
            end if;
            
          when DONE =>
            status_processing <= '0';
            status_ready <= '1';
            process_state <= IDLE;
            
        end case;
        
      end if;
    end if;
  end process;

end architecture;