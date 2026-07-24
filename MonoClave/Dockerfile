# Use SDK image for development
FROM mcr.microsoft.com/dotnet/sdk:8.0
WORKDIR /app

# Copy project files and restore dependencies
COPY *.csproj ./
RUN dotnet restore

# Copy the rest of the code correctly
COPY . ./

# Expose port
EXPOSE 5000

# Run with watch to support live code changes
ENTRYPOINT ["dotnet", "watch", "run", "--urls", "http://0.0.0.0:5000"]