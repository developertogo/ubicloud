# frozen_string_literal: true

require_relative "../model/spec_helper"

RSpec.describe Prog::RotateSshKey do
  subject(:rsk) { described_class.new(st) }

  let(:old_key) { SshKey.new(Ed25519::SigningKey.generate) }
  let(:new_key) { SshKey.generate }

  let(:sshable) {
    Sshable.create(
      host: "test.localhost",
      unix_user: "ubi",
      raw_private_key_1: old_key.keypair,
    )
  }

  let(:st) {
    Strand.create_with_id(sshable, prog: "RotateSshKey", label: "start")
  }

  describe "#start" do
    it "generates a new P-384 key and naps before rotating" do
      expect { rsk.start }.to hop("rotate", nap: Strand::LEASE_EXPIRATION)
      expect(sshable.reload.keys.map { it.public_key.split.first }).to eq %w[ssh-ed25519 ecdsa-sha2-nistp384]
      expect(rsk.deadline_message).to eq "rotate the login key of #{sshable.ubid}"
    end

    it "keeps an existing pending key" do
      existing_key = SshKey.generate
      sshable.update(raw_private_key_2: existing_key.keypair)

      expect { rsk.start }.to hop("rotate", nap: Strand::LEASE_EXPIRATION)
      expect(sshable.reload.raw_private_key_2).to eq existing_key.keypair
    end
  end

  describe "#before_run" do
    it "pops when the sshable is gone" do
      sshable.destroy

      expect { rsk.before_run }.to exit({"msg" => "sshable is gone"})
    end

    it "exits when the destroy semaphore is set" do
      Semaphore.incr(st.id, "destroy")

      expect { rsk.before_run }.to exit({"msg" => "exiting early due to destroy semaphore"})
    end
  end

  describe "#rotate" do
    let(:install_cmd) {
      <<~SH
        set -ueo pipefail
        grep -qxF #{new_key.public_key.shellescape} ~/.ssh/authorized_keys || printf '\\n%s\\n' #{new_key.public_key.shellescape} >> ~/.ssh/authorized_keys
      SH
    }

    let(:retire_cmd) {
      swap_key = "s|#{old_key.public_key}|#{new_key.public_key}|"
      <<~SH
        set -ueo pipefail
        umask 077
        tmp=$(mktemp ~/.ssh/authorized_keys.XXXXXX)
        grep -vF #{old_key.public_key.shellescape} ~/.ssh/authorized_keys > "$tmp"
        grep -qxF #{new_key.public_key.shellescape} "$tmp"
        sync "$tmp"
        mv "$tmp" ~/.ssh/authorized_keys
        rm -f ~/.ssh/authorized_keys2
        sync ~/.ssh
        if sudo test -e /home/rhizome/.ssh/authorized_keys; then
          echo #{new_key.public_key.shellescape} | sudo -u rhizome tee /home/rhizome/.ssh/authorized_keys.new > /dev/null
          sudo sync /home/rhizome/.ssh/authorized_keys.new
          sudo mv /home/rhizome/.ssh/authorized_keys.new /home/rhizome/.ssh/authorized_keys
          sudo sync /home/rhizome/.ssh
        fi
        if sudo test -e /root/.ssh/authorized_keys; then
          sudo sed -i #{swap_key.shellescape} /root/.ssh/authorized_keys
        fi
      SH
    }

    it "installs the new key, retires the old key, and promotes the new key in the database" do
      sshable.update(raw_private_key_2: new_key.keypair)
      create_vm(id: sshable.id, public_key: old_key.public_key)
      sess = Net::SSH::Connection::Session.allocate
      expect(rsk.sshable).to receive(:_cmd).with(install_cmd).ordered
      expect(Net::SSH).to receive(:start).with("test.localhost", "ubi", hash_including(key_data: [new_key.private_key])).and_yield(sess).ordered
      expect(rsk.sshable).to receive(:_cmd).with(retire_cmd, session: sess).ordered
      expect { rsk.rotate }.to hop("test_rotation")
      expect(sshable.reload.keys.map(&:public_key)).to eq [new_key.public_key]
      expect(Vm[sshable.id].public_key).to eq new_key.public_key
    end

    it "pops when no rotation is in progress" do
      expect(rsk.sshable).not_to receive(:_cmd)
      expect(Net::SSH).not_to receive(:start)
      expect { rsk.rotate }.to exit({"msg" => "no login key rotation in progress"})
    end

    it "keeps both keys when the new key is rejected" do
      sshable.update(raw_private_key_2: new_key.keypair)
      expect(rsk.sshable).to receive(:_cmd).with(install_cmd)
      expect(Net::SSH).to receive(:start).and_raise(Net::SSH::AuthenticationFailed.new("ubi"))
      expect { rsk.rotate }.to raise_error(Net::SSH::AuthenticationFailed)
      expect(sshable.reload.keys.map(&:public_key)).to eq [old_key.public_key, new_key.public_key]
    end

    it "keeps both keys when retiring the old key fails" do
      sshable.update(raw_private_key_2: new_key.keypair)
      sess = Net::SSH::Connection::Session.allocate
      expect(rsk.sshable).to receive(:_cmd).with(install_cmd)
      expect(Net::SSH).to receive(:start).with("test.localhost", "ubi", hash_including(key_data: [new_key.private_key])).and_yield(sess)
      expect(rsk.sshable).to receive(:_cmd).with(retire_cmd, session: sess).and_raise(Sshable::SshError.new(retire_cmd, "", "", 1, nil))
      expect { rsk.rotate }.to raise_error(Sshable::SshError)
      expect(sshable.reload.keys.map(&:public_key)).to eq [old_key.public_key, new_key.public_key]
    end

    it "fails if the stored keys change while it runs" do
      sshable.update(raw_private_key_2: new_key.keypair)
      other_key = SshKey.generate
      sess = Net::SSH::Connection::Session.allocate
      expect(rsk.sshable).to receive(:_cmd).with(install_cmd)
      expect(Net::SSH).to receive(:start).with("test.localhost", "ubi", hash_including(key_data: [new_key.private_key])).and_yield(sess)
      expect(rsk.sshable).to receive(:_cmd).with(retire_cmd, session: sess) do
        sshable.update(raw_private_key_2: other_key.keypair)
      end
      expect { rsk.rotate }.to raise_error(RuntimeError, "Unexpected number of changed records: 0")
      expect(sshable.reload.keys.map(&:public_key)).to eq [old_key.public_key, other_key.public_key]
    end

    it "fails if another rotation promotes while it runs" do
      sshable.update(raw_private_key_2: new_key.keypair)
      sess = Net::SSH::Connection::Session.allocate
      expect(rsk.sshable).to receive(:_cmd).with(install_cmd) do
        sshable.this.update(raw_private_key_1: Sequel[:raw_private_key_2], raw_private_key_2: nil)
        rsk.sshable.reload
      end
      expect(Net::SSH).to receive(:start).with("test.localhost", "ubi", hash_including(key_data: [new_key.private_key])).and_yield(sess)
      expect(rsk.sshable).to receive(:_cmd).with(retire_cmd, session: sess)
      expect { rsk.rotate }.to raise_error(RuntimeError, "Unexpected number of changed records: 0")
      expect(sshable.reload.keys.map(&:public_key)).to eq [new_key.public_key]
    end
  end

  describe "#test_rotation" do
    let(:sess) { Net::SSH::Connection::Session.allocate }

    before do
      sshable.update(raw_private_key_1: new_key.keypair)
      expect(Net::SSH).to receive(:start).with("test.localhost", "ubi", hash_including(key_data: sshable.keys.map(&:private_key))).and_yield(sess)
    end

    it "can connect with the current keys" do
      expect(rsk.sshable).to receive(:_cmd).with("true", session: sess)
      expect { rsk.test_rotation }.to exit({"msg" => "key rotated successfully"})
    end

    it "propagates a failing command" do
      expect(rsk.sshable).to receive(:_cmd).with("true", session: sess).and_raise(Sshable::SshError.new("true", "", "", 1, nil))
      expect { rsk.test_rotation }.to raise_error(Sshable::SshError)
    end
  end
end
