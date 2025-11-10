# Local MongoDB Migration Guide

## ✅ Prerequisites Complete
- ✓ MongoDB installed via Homebrew
- ✓ MongoDB service running
- ✓ Code updated to support local connections

## 📝 Migration Steps

### Step 1: Update Your Secrets

You need to update the `MONGO_URI` in your encrypted secrets file to point to your local MongoDB instance.

#### Option A: Recreate secrets.enc (Recommended)

1. **Backup your current secrets.enc** (optional but recommended):
   ```bash
   cp secrets.enc secrets.enc.backup
   ```

2. **Run the encryption script**:
   ```bash
   python encrypt_secrets.py
   ```

3. **When prompted for MONGO_URI, enter**:
   ```
   mongodb://localhost:27017
   ```
   
   This connects to your local MongoDB instance on the default port.

4. **Keep your other secrets the same** (Gemini API key, Twilio, etc.)

#### Option B: Manual Update (Advanced)

If you want to manually decrypt, edit, and re-encrypt:

```python
from crypto_simple import load_encrypted, save_encrypted

# 1. Decrypt existing secrets
passphrase = input("Enter your current passphrase: ")
secrets = load_encrypted('secrets.enc', passphrase)

# 2. Update MongoDB URI
secrets['MONGO_URI'] = 'mongodb://localhost:27017'

# 3. Re-encrypt and save
save_encrypted(secrets, 'secrets.enc', passphrase)
print("✅ Secrets updated successfully!")
```

### Step 2: Test the Connection

1. **Start your app**:
   ```bash
   streamlit run app.py
   ```

2. **Load secrets in the Security tab**:
   - Go to "Security" tab
   - Enter your passphrase
   - Click "Load Secrets"

3. **Verify connection**:
   - You should see: "✅ Local MongoDB connection established successfully"
   - Go to "Email Analysis" tab
   - Scan some emails
   - Check "History" tab to verify data is being saved

### Step 3: Migrate Existing Data (Optional)

If you want to migrate your existing data from MongoDB Atlas to local:

#### Using MongoDB Database Tools

1. **Install MongoDB Database Tools** (if not already installed):
   ```bash
   brew install mongodb-database-tools
   ```

2. **Export from Atlas**:
   ```bash
   # Replace with your Atlas connection string
   mongodump --uri="mongodb+srv://username:password@cluster.mongodb.net/phishguard" \
             --out=./mongodb_backup
   ```

3. **Import to Local**:
   ```bash
   mongorestore --uri="mongodb://localhost:27017" \
                --db=phishguard \
                ./mongodb_backup/phishguard
   ```

#### Using MongoDB Compass (GUI Method)

1. Download [MongoDB Compass](https://www.mongodb.com/try/download/compass)
2. Connect to Atlas (cloud)
3. Export collection: `phishguard.email_analyses`
4. Connect to `localhost:27017`
5. Import the exported data

### Step 4: Verify Migration

1. **Check database**:
   ```bash
   mongosh
   ```
   
   Then in the MongoDB shell:
   ```javascript
   use phishguard
   db.email_analyses.countDocuments()
   db.email_analyses.find().limit(5).pretty()
   ```

2. **In PhishGuard**:
   - Go to "History" tab
   - You should see your migrated analyses
   - Signatures should still be valid

## 🔧 MongoDB Local Configuration

### View MongoDB Logs
```bash
tail -f /opt/homebrew/var/log/mongodb/mongo.log
```

### Stop MongoDB
```bash
brew services stop mongodb-community
```

### Start MongoDB
```bash
brew services start mongodb-community
```

### Restart MongoDB
```bash
brew services restart mongodb-community
```

### MongoDB Shell Access
```bash
mongosh
```

## 🔐 Security Considerations

### Current Setup (Development)
- ✓ Local MongoDB running without authentication
- ✓ Only accessible from localhost
- ✓ Good for development and testing

### Production Hardening (Optional)

If you want to add authentication to local MongoDB:

1. **Create admin user**:
   ```bash
   mongosh
   ```
   ```javascript
   use admin
   db.createUser({
     user: "admin",
     pwd: "your-strong-password",
     roles: [ { role: "userAdminAnyDatabase", db: "admin" } ]
   })
   ```

2. **Create app user**:
   ```javascript
   use phishguard
   db.createUser({
     user: "phishguard_app",
     pwd: "another-strong-password",
     roles: [ { role: "readWrite", db: "phishguard" } ]
   })
   ```

3. **Enable authentication** in MongoDB config:
   - Edit: `/opt/homebrew/etc/mongod.conf`
   - Add:
     ```yaml
     security:
       authorization: enabled
     ```

4. **Restart MongoDB**:
   ```bash
   brew services restart mongodb-community
   ```

5. **Update MONGO_URI** in secrets.enc:
   ```
   mongodb://phishguard_app:another-strong-password@localhost:27017/phishguard
   ```

## 📊 Comparison: Local vs Cloud

| Feature | Local MongoDB | MongoDB Atlas |
|---------|--------------|---------------|
| Cost | Free | Free tier (512MB), then paid |
| Setup | Requires local installation | Cloud-hosted, instant |
| Performance | Fast (no network latency) | Network dependent |
| Accessibility | Only from your machine | Accessible from anywhere |
| Backups | Manual (you manage) | Automatic |
| Scalability | Limited to your hardware | Easily scalable |
| Security | Your responsibility | Managed by MongoDB |
| Best For | Development, testing, privacy | Production, team access |

## 🎯 Benefits of Local MongoDB

✅ **Privacy**: Your data never leaves your machine  
✅ **Speed**: No network latency  
✅ **Offline**: Works without internet  
✅ **Cost**: Completely free  
✅ **Control**: Full control over configuration  
✅ **Development**: Easier debugging and testing  

## ⚠️ Potential Issues & Solutions

### Issue: Connection Timeout
**Solution**: Verify MongoDB is running:
```bash
brew services list | grep mongodb
```

### Issue: Database Not Found
**Solution**: MongoDB creates databases automatically on first write. Just use it!

### Issue: Port Already in Use
**Solution**: Check what's using port 27017:
```bash
lsof -i :27017
```

### Issue: Permission Denied
**Solution**: Check MongoDB data directory permissions:
```bash
ls -la /opt/homebrew/var/mongodb
```

## 🔄 Switching Back to Atlas

If you need to switch back to MongoDB Atlas:

1. Update `MONGO_URI` in secrets.enc to your Atlas connection string
2. Reload secrets in the app
3. The code automatically detects cloud vs local

## 📚 Additional Resources

- [MongoDB Manual](https://docs.mongodb.com/manual/)
- [MongoDB Compass](https://www.mongodb.com/products/compass) - GUI for MongoDB
- [Studio 3T](https://studio3t.com/) - Alternative GUI tool
- [MongoDB Shell (mongosh)](https://www.mongodb.com/docs/mongodb-shell/)

## ✅ Migration Checklist

- [ ] MongoDB service is running locally
- [ ] Updated MONGO_URI in secrets.enc
- [ ] Tested connection in PhishGuard app
- [ ] Verified data is being saved (check History tab)
- [ ] (Optional) Migrated existing data from Atlas
- [ ] (Optional) Configured authentication for production
- [ ] Backed up secrets.enc file

---

**Questions?** The code now supports both local and cloud MongoDB seamlessly. Just update the URI and go! 🚀
